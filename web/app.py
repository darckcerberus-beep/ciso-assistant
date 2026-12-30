"""Flask Web Application for CISO Assistant Orchestration and Example Applications Manager.

Provides a full-featured Web UI and REST API mirroring and extending all capabilities of main.py:
- Live Status Dashboard & Inventory (DPP & VDD applications, lifecycle statuses, metrics)
- Example Application Provisioning (all or specific apps with framework validation)
- Interactive Audit Demo Intake (assigning unanswered assessments to users)
- Dynamic Risk Scenario & Applied Control Generation (live UI, profile, or custom YAML answers)
- Existing & Planned Control Linking to Risk Scenarios
- Application Removal and Teardown
- Offline Simulation Studio (4x4 risk matrix visualization, inverse likelihood & impact scoring)
- Disaster Recovery & Backup Management (snapshots, database dumps, inspection, restore, upload/download)
- Legacy Orchestration Pipeline Runner
- Real-time Console Log Streaming via Server-Sent Events (SSE)
"""

import contextlib
import contextvars
from datetime import datetime, timezone
import html as html_lib
import io
import json
import logging
import os
from pathlib import Path
import queue
import sys
import threading
import time
from typing import Any
from collections.abc import Callable
import urllib.parse
import uuid

try:
    from flask import (
        Flask,
        Response,
        abort,
        g,
        jsonify,
        redirect,
        render_template,
        request,
        send_from_directory,
    )
    from werkzeug.utils import secure_filename
    HAS_FLASK = True
except ImportError:
    Flask = None  # type: ignore
    Response = None  # type: ignore
    abort = None  # type: ignore
    g = None  # type: ignore
    jsonify = None  # type: ignore
    redirect = None  # type: ignore
    render_template = None  # type: ignore
    request = None  # type: ignore
    send_from_directory = None  # type: ignore
    secure_filename = None  # type: ignore
    HAS_FLASK = False

from classes import utils
from classes.examples_manager import (
    EXAMPLE_FOLDER_NAME,
    FRAMEWORK_CATALOG,
    ExamplesManager,
)
from classes.integrations import import_department_external_entity_model
from classes.organization.domain import criticality_mapping
from tests.test_application_scenarios import ApplicationRiskSimulator

LOGGER = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Background Task & Real-time Log Streaming Engine
# ---------------------------------------------------------------------------

class TaskLogHandler(logging.Handler):
    """Logging handler that routes formatted log messages from a single task thread into its log queue."""

    def __init__(self, callback: Callable[[str], None], thread_id: int | None = None):
        super().__init__()
        self.callback = callback
        self.thread_id = thread_id
        self.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s", datefmt="%H:%M:%S"))

    def emit(self, record: logging.LogRecord) -> None:
        if self.thread_id is not None and record.thread != self.thread_id:
            return
        try:
            msg = self.format(record)
            self.callback(msg)
        except Exception:
            self.handleError(record)


class TaskStreamWriter(io.TextIOBase):
    """Stream wrapper redirecting writes from a specific task thread while preserving original stream."""

    def __init__(self, callback: Callable[[str], None], original_stream: io.TextIOBase, thread_id: int | None = None):
        self.callback = callback
        self.original_stream = original_stream
        self.thread_id = thread_id
        self._buffer = ""

    def write(self, s: str) -> int:
        with contextlib.suppress(Exception):
            self.original_stream.write(s)
            self.original_stream.flush()

        if self.thread_id is not None and threading.get_ident() != self.thread_id:
            return len(s)

        self._buffer += s
        while "\n" in self._buffer:
            line, self._buffer = self._buffer.split("\n", 1)
            line_clean = line.strip("\r")
            if line_clean:
                self.callback(line_clean)
        return len(s)

    def flush(self) -> None:
        if self._buffer.strip():
            self.callback(self._buffer.strip())
            self._buffer = ""
        with contextlib.suppress(Exception):
            self.original_stream.flush()


class BackgroundTaskManager:
    """Manages asynchronous tasks with a sequential FIFO queue, real-time log capturing, and event notifications."""

    def __init__(self, max_history: int = 50, max_workers: int = 1):
        self.max_history = max_history
        self.max_workers = max_workers
        self.tasks: dict[str, dict[str, Any]] = {}
        self.events: dict[str, threading.Event] = {}
        self._lock = threading.RLock()
        self._queue: queue.Queue = queue.Queue()
        self._current_task_id: str | None = None
        self._workers: list[threading.Thread] = []
        self._stop_event = threading.Event()
        self._ensure_workers()

    def _ensure_workers(self) -> None:
        """Ensure background worker threads are alive and running."""
        with self._lock:
            if self._stop_event.is_set():
                return
            self._workers = [w for w in self._workers if w.is_alive()]
            while len(self._workers) < self.max_workers:
                worker = threading.Thread(target=self._worker_loop, daemon=True)
                worker.start()
                self._workers.append(worker)

    def _worker_loop(self) -> None:
        """Continuously pull tasks from the FIFO queue and execute them sequentially."""
        while not self._stop_event.is_set():
            try:
                item = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue

            if item is None:
                self._queue.task_done()
                break

            task_id, func, args, kwargs, task_ctx = item
            try:
                if task_ctx is not None:
                    task_ctx.run(self._run_task, task_id, func, *args, **kwargs)
                else:
                    self._run_task(task_id, func, *args, **kwargs)
            finally:
                self._queue.task_done()

    def create_task(self, name: str, func: Callable[..., Any], *args: Any, **kwargs: Any) -> str:
        """Create, enqueue, and launch a background task via the sequential FIFO queue.

        Captures the caller's contextvars (including per-user CISO Assistant AuthContext)
        so the task executes with the authenticated user's exact permissions.
        """
        self._ensure_workers()
        task_id = f"task_{int(time.time())}_{uuid.uuid4().hex[:6]}"
        now_iso = datetime.now(timezone.utc).isoformat()
        auth_ctx = utils.get_auth_context()
        task_ctx = contextvars.copy_context()
        owner_id = auth_ctx.user_id if auth_ctx is not None else None
        owner_email = (auth_ctx.email or auth_ctx.display_name) if auth_ctx is not None else ""
        task_info = {
            "id": task_id,
            "name": name,
            "status": "queued",  # queued, running, completed, failed, cancelled
            "owner_id": owner_id,
            "owner_email": owner_email,
            "queued_at": now_iso,
            "started_at": None,
            "finished_at": None,
            "logs": [],
            "result": None,
            "error": None,
            "log_subscribers": [],
        }

        with self._lock:
            self.tasks[task_id] = task_info
            # Prune old completed/failed/cancelled tasks if exceeding history
            while len(self.tasks) > self.max_history:
                pruned = False
                for oldest_id in list(self.tasks):
                    if oldest_id != task_id and self.tasks[oldest_id]["status"] in ("completed", "failed", "cancelled"):
                        del self.tasks[oldest_id]
                        pruned = True
                        break
                if not pruned:
                    break

            active = self._current_task_id is not None
            pos = len(self._queue.queue) + (1 if active else 0)

        if pos > 0:
            ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
            task_info["logs"].append(
                f"[{ts}] === Task enqueued in position #{pos}. Waiting for previous operations to complete... ==="
            )

        self._queue.put((task_id, func, args, kwargs, task_ctx))
        return task_id

    @staticmethod
    def can_access_task(task_info: dict[str, Any], viewer_id: str | None = None, is_admin: bool = True) -> bool:
        """Return True if the viewer is allowed to see/manage the given task."""
        if is_admin or viewer_id is None:
            return True
        owner_id = task_info.get("owner_id")
        if owner_id is None:
            return False
        return owner_id == viewer_id

    def _run_task(self, task_id: str, func: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        """Execute a task pulled from the FIFO queue."""
        with self._lock:
            task_info = self.tasks.get(task_id)
            if not task_info or task_info.get("status") == "cancelled":
                return
            task_info["status"] = "running"
            task_info["started_at"] = datetime.now(timezone.utc).isoformat()
            self._current_task_id = task_id
            name = task_info["name"]
            owner_email = task_info.get("owner_email") or ""

        log_queue: list[str] = task_info["logs"]

        def append_log(line: str):
            ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
            entry = f"[{ts}] {line}"
            with self._lock:
                log_queue.append(entry)
                for sub in list(task_info["log_subscribers"]):
                    with contextlib.suppress(Exception):
                        sub(entry)

        actor_suffix = f" (user: {owner_email})" if owner_email else ""
        append_log(f"=== Started: {name}{actor_suffix} ===")

        current_tid = threading.get_ident()
        stream_writer = TaskStreamWriter(append_log, sys.stdout, thread_id=current_tid)
        log_handler = TaskLogHandler(append_log, thread_id=current_tid)

        root_logger = logging.getLogger()
        root_logger.addHandler(log_handler)

        final_status = "failed"
        try:
            with contextlib.redirect_stdout(stream_writer), contextlib.redirect_stderr(stream_writer):
                res = func(*args, **kwargs)
            task_info["result"] = res
            final_status = "completed"
            append_log(f"=== Successfully completed: {name} ===")
        except Exception as e:
            task_info["error"] = str(e)
            final_status = "failed"
            append_log(f"[ERROR] Task failed: {e}")
            LOGGER.exception("Task %s failed", task_id)
        finally:
            stream_writer.flush()
            root_logger.removeHandler(log_handler)
            finished_iso = datetime.now(timezone.utc).isoformat()
            with self._lock:
                task_info["status"] = final_status
                task_info["finished_at"] = finished_iso
                if self._current_task_id == task_id:
                    self._current_task_id = None
            for cb in list(getattr(self, "_on_complete_callbacks", [])):
                with contextlib.suppress(Exception):
                    cb(task_id, final_status)

    def _get_queue_position_unlocked(self, task_id: str) -> int | None:
        """Internal helper to calculate queue position when self._lock is already held."""
        if self._current_task_id == task_id:
            return 0
        for idx, item in enumerate(list(self._queue.queue), start=1):
            if item[0] == task_id:
                return idx
        return None

    def get_queue_position(self, task_id: str) -> int | None:
        """Return 1-based queue position if waiting in queue, 0 if currently running, or None if done/not found."""
        with self._lock:
            return self._get_queue_position_unlocked(task_id)

    def get_queue_status(self, viewer_id: str | None = None, is_admin: bool = True) -> dict[str, Any]:
        """Return a snapshot of current queue state scoped to the viewer."""
        with self._lock:
            queued_items = list(self._queue.queue)
            active_info = None
            if self._current_task_id and self._current_task_id in self.tasks:
                t = self.tasks[self._current_task_id]
                if self.can_access_task(t, viewer_id=viewer_id, is_admin=is_admin):
                    active_info = {
                        "id": t["id"],
                        "name": t["name"],
                        "status": t["status"],
                        "owner_email": t.get("owner_email") or "",
                        "started_at": t.get("started_at"),
                    }
            queued_list = []
            for idx, item in enumerate(queued_items, start=1):
                if item is None:
                    continue
                tid = item[0]
                t = self.tasks.get(tid)
                if t and self.can_access_task(t, viewer_id=viewer_id, is_admin=is_admin):
                    queued_list.append({
                        "id": t["id"],
                        "name": t["name"],
                        "status": t["status"],
                        "owner_email": t.get("owner_email") or "",
                        "queued_at": t.get("queued_at"),
                        "position": idx,
                    })
            return {
                "active_task": active_info,
                "queue_length": len(queued_list),
                "queued_tasks": queued_list,
                "max_workers": self.max_workers,
            }

    def clear_queue(self, viewer_id: str | None = None, is_admin: bool = True) -> int:
        """Clear waiting tasks from the queue (all tasks for admins, own tasks for regular users)."""
        with self._lock:
            cleared_count = 0
            retained_items = []
            while not self._queue.empty():
                try:
                    item = self._queue.get_nowait()
                except (queue.Empty, IndexError):
                    break
                if item is None:
                    self._queue.task_done()
                    retained_items.append(item)
                    continue
                task_id = item[0]
                task_info = self.tasks.get(task_id)
                if task_info and not self.can_access_task(task_info, viewer_id=viewer_id, is_admin=is_admin):
                    self._queue.task_done()
                    retained_items.append(item)
                    continue
                if task_info and task_info["status"] == "queued":
                    task_info["status"] = "cancelled"
                    task_info["finished_at"] = datetime.now(timezone.utc).isoformat()
                    task_info["logs"].append("[CANCELLED] Task cancelled while waiting in queue.")
                self._queue.task_done()
                cleared_count += 1
            for item in retained_items:
                self._queue.put(item)
            return cleared_count

    def stop(self, timeout: float = 2.0) -> None:
        """Stop background worker threads."""
        self._stop_event.set()
        with self._lock:
            for _ in range(self.max_workers):
                self._queue.put(None)
            for w in self._workers:
                w.join(timeout=timeout)
            self._workers.clear()

    def get_task(self, task_id: str, viewer_id: str | None = None, is_admin: bool = True) -> dict[str, Any] | None:
        """Retrieve task information dictionary if visible to the viewer."""
        with self._lock:
            info = self.tasks.get(task_id)
            if not info or not self.can_access_task(info, viewer_id=viewer_id, is_admin=is_admin):
                return None
            return {
                "id": info["id"],
                "name": info["name"],
                "status": info["status"],
                "owner_id": info.get("owner_id"),
                "owner_email": info.get("owner_email") or "",
                "queued_at": info.get("queued_at"),
                "started_at": info["started_at"],
                "finished_at": info["finished_at"],
                "logs": list(info["logs"]),
                "result": info["result"],
                "error": info["error"],
                "queue_position": self._get_queue_position_unlocked(task_id),
            }

    def list_tasks(self, viewer_id: str | None = None, is_admin: bool = True) -> list[dict[str, Any]]:
        """List summary of all tracked tasks visible to the viewer."""
        with self._lock:
            return [
                {
                    "id": t["id"],
                    "name": t["name"],
                    "status": t["status"],
                    "owner_id": t.get("owner_id"),
                    "owner_email": t.get("owner_email") or "",
                    "queued_at": t.get("queued_at"),
                    "started_at": t["started_at"],
                    "finished_at": t["finished_at"],
                    "error": t["error"],
                    "log_count": len(t["logs"]),
                    "queue_position": self._get_queue_position_unlocked(t["id"]),
                }
                for t in reversed(list(self.tasks.values()))
                if self.can_access_task(t, viewer_id=viewer_id, is_admin=is_admin)
            ]


TASK_MANAGER = BackgroundTaskManager()


# ---------------------------------------------------------------------------
# App Factory & Routes
# ---------------------------------------------------------------------------

def create_app(test_config: dict[str, Any] | None = None, manager: ExamplesManager | None = None) -> Any:
    """Create and configure the Flask Web Application."""
    if not HAS_FLASK:
        raise RuntimeError("Flask and Werkzeug are required to run the web application.")
    app = Flask(
        __name__,
        template_folder=str(Path(__file__).resolve().parent / "templates"),
        static_folder=str(Path(__file__).resolve().parent / "static"),
    )
    app.config["TEMPLATES_AUTO_RELOAD"] = True
    app.jinja_env.auto_reload = True

    if test_config:
        app.config.update(test_config)

    auth_mode = str(app.config.get("AUTH_MODE") or os.getenv("ORCHESTRATOR_AUTH_MODE", "auto")).strip().lower()
    if auth_mode not in ("auto", "session", "api_key"):
        LOGGER.warning("Unknown AUTH_MODE '%s'; defaulting to 'auto'.", auth_mode)
        auth_mode = "auto"
    app.config["AUTH_MODE"] = auth_mode

    if "TRUST_PROXY_HOST" not in app.config:
        env_trust = os.getenv("ORCHESTRATOR_TRUST_PROXY_HOST", "").strip().lower()
        app.config["TRUST_PROXY_HOST"] = env_trust in ("1", "true", "yes", "on")

    sso_login_raw = str(
        app.config.get("SSO_LOGIN")
        if "SSO_LOGIN" in app.config
        else os.getenv("ORCHESTRATOR_SSO_LOGIN", "false")
    ).strip().lower()
    if sso_login_raw in ("1", "true", "yes", "on", "force"):
        sso_login_mode = "true"
    elif sso_login_raw == "auto":
        sso_login_mode = "auto"
    else:
        sso_login_mode = "false"
    app.config["SSO_LOGIN"] = sso_login_mode

    if manager is None:
        manager = app.config.get("manager") or ExamplesManager()
    app.manager = manager

    # Local-server / global-admin endpoints that must enforce CISO Assistant is_admin
    # (CISO Assistant API endpoints already enforce RBAC per user token natively).
    _ADMIN_ONLY_ENDPOINTS: dict[str, set[str]] = {
        "api_backups": {"GET"},
        "api_backup_create": {"POST"},
        "api_backup_inspect": {"GET"},
        "api_backup_download": {"GET"},
        "api_backup_upload": {"POST"},
        "api_backup_restore": {"POST"},
        "api_backup_delete": {"DELETE"},
        "api_framework_snapshots_list": {"GET"},
        "api_framework_snapshot_create": {"POST"},
        "api_framework_snapshot_restore": {"POST"},
        "api_framework_snapshot_diff": {"POST"},
        "api_framework_load": {"POST"},
        "api_framework_unload": {"POST"},
        "api_sbd_governance_mode": {"POST"},
        "api_remove": {"POST"},
        "api_run_pipeline": {"POST"},
        "api_model_import": {"POST"},
        "api_provision_all": {"POST"},
        "api_risk_approvers": {"POST"},
    }

    def _get_safe_api_prefix() -> str:
        raw_prefix = request.headers.get("X-Forwarded-Prefix", "").strip()
        if (
            raw_prefix
            and raw_prefix.startswith("/")
            and not raw_prefix.startswith("//")
            and "://" not in raw_prefix
        ):
            return raw_prefix.rstrip("/")
        return ""

    def _extract_request_token() -> tuple[str | None, str | None]:
        auth_header = (request.headers.get("Authorization") or "").strip()
        if auth_header.lower().startswith("token "):
            hdr_token = auth_header[6:].strip()
            if hdr_token:
                return hdr_token, "header"
        cookie_token = (request.cookies.get("token") or "").strip()
        if cookie_token:
            return cookie_token, "cookie"
        return None, None

    def _is_loopback_request() -> bool:
        if app.config.get("TESTING"):
            return True
        if (
            request.headers.get("X-Forwarded-For")
            or request.headers.get("X-Forwarded-Proto")
            or request.headers.get("X-Forwarded-Host")
            or request.headers.get("Forwarded")
        ):
            return False
        return request.remote_addr in ("127.0.0.1", "::1", "localhost", None)

    def _should_use_sso_login() -> bool:
        mode = app.config.get("SSO_LOGIN", "false")
        if mode == "true":
            return True
        if mode == "auto":
            return utils.is_sso_enabled_on_backend()
        return False

    def _build_login_url(api_prefix: str) -> str:
        use_sso = _should_use_sso_login()
        if api_prefix:
            next_path = f"{api_prefix}/"
            encoded_next = urllib.parse.quote(next_path, safe="")
            if use_sso:
                return f"/login?sso&next={encoded_next}"
            return f"/login?next={encoded_next}"
        base_login = f"{utils.get_public_base_url().rstrip('/')}/login"
        return f"{base_login}?sso" if use_sso else base_login

    def _normalize_host_for_csrf(host: str, scheme: str = "") -> str:
        """Normalize host[:port] for CSRF origin comparison, stripping default ports (:443/:80)
        while preserving non-standard ports (e.g. localhost:8443)."""
        clean = (host or "").split(",")[0].strip().lower()
        if not clean:
            return ""
        scheme_l = (scheme or "").split(",")[0].strip().lower()
        if clean.startswith("["):
            # IPv6 literal like [::1]:8443 or [::1]:443
            if scheme_l == "https" and clean.endswith("]:443"):
                return clean[:-4]
            if scheme_l == "http" and clean.endswith("]:80"):
                return clean[:-3]
            return clean
        if ":" in clean:
            hostname, port = clean.rsplit(":", 1)
            if (scheme_l == "https" and port == "443") or (scheme_l == "http" and port == "80"):
                return hostname
        return clean

    def _build_logout_url(api_prefix: str) -> str:
        if api_prefix:
            return "/logout"
        return f"{utils.get_public_base_url().rstrip('/')}/logout"

    def _render_signin_required_html(login_url: str, message: str, status_code: int = 401) -> Response:
        ciso_orch_url = f"{utils.get_public_base_url().rstrip('/')}/orchestrator/"
        safe_msg = html_lib.escape(message)
        safe_login = html_lib.escape(login_url, quote=True)
        safe_orch = html_lib.escape(ciso_orch_url, quote=True)
        body = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Sign In Required - CISO Assistant Orchestrator</title>
  <style>
    body {{ margin:0; font-family: system-ui, -apple-system, sans-serif; background:#0a1024; color:#e2e8f0; display:flex; align-items:center; justify-content:center; min-height:100vh; }}
    .card {{ max-width:520px; background:#111936; border:1px solid #1e293b; border-radius:16px; padding:32px; box-shadow:0 20px 50px rgba(0,0,0,0.45); }}
    h1 {{ margin:0 0 12px; font-size:20px; color:#fff; }}
    p {{ margin:0 0 18px; font-size:14px; line-height:1.55; color:#94a3b8; }}
    a.btn {{ display:inline-block; background:#4f46e5; color:#fff; text-decoration:none; padding:10px 18px; border-radius:10px; font-weight:600; font-size:14px; margin-right:10px; }}
    a.btn:hover {{ background:#6366f1; }}
    a.sec {{ display:inline-block; color:#93c5fd; text-decoration:none; font-size:13px; }}
    code {{ background:#0f172a; padding:2px 6px; border-radius:4px; color:#cbd5e1; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>CISO Assistant Sign-In Required</h1>
    <p>{safe_msg}</p>
    <p>Sign in to CISO Assistant (local account or Entra ID SSO) and open the orchestrator via the same-origin proxy URL <code>{safe_orch}</code>.</p>
    <div>
      <a class="btn" href="{safe_orch}">Open via CISO Assistant</a>
      <a class="sec" href="{safe_login}">Go to CISO Assistant Login</a>
    </div>
  </div>
</body>
</html>"""
        return Response(body, status=status_code, mimetype="text/html")

    def _current_viewer() -> tuple[str | None, bool]:
        ctx = utils.get_auth_context()
        if ctx is None:
            return None, True
        return ctx.user_id, ctx.is_admin

    def _current_user_public_dict() -> dict[str, Any]:
        ctx = utils.get_auth_context()
        if ctx is not None:
            return ctx.to_public_dict()
        return {
            "id": "api_key",
            "email": "",
            "display_name": "Local API Key",
            "is_admin": True,
            "is_sso": False,
            "is_local": True,
            "is_auditee": False,
            "roles": [],
            "accessible_domains": [],
            "auth_source": "api_key",
        }

    @app.before_request
    def authenticate_request():
        """Authenticate each incoming request using the user's CISO Assistant session.

        Works identically for local accounts (test instance) and Entra ID SSO (prod instance)
        because CISO Assistant sets the `token` Knox cookie on `/` for both login flows.
        """
        api_prefix = _get_safe_api_prefix()
        g.api_prefix = api_prefix
        g.auth_token_reset = None
        g.auth_context = None

        if request.path in ("/health", "/api/health"):
            return None

        mode = app.config.get("AUTH_MODE", "auto")
        login_url = _build_login_url(api_prefix)
        is_api_route = request.path.startswith("/api/")

        if mode == "api_key":
            g.auth_token_reset = utils.set_auth_context(None)
            return None

        raw_token, token_source = _extract_request_token()

        if raw_token:
            status, ctx = utils.validate_user_token(raw_token, auth_source=token_source or "cookie")
            if status == "ok" and ctx is not None:
                # CSRF protection for cookie-authenticated mutating requests
                if token_source == "cookie" and request.method in ("POST", "PUT", "PATCH", "DELETE"):
                    sec_fetch_site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
                    if sec_fetch_site == "cross-site":
                        return jsonify({"error": "Cross-site request rejected (CSRF protection)."}), 403
                    origin_hdr = (request.headers.get("Origin") or request.headers.get("Referer") or "").strip()
                    if origin_hdr:
                        if origin_hdr.lower() == "null":
                            return jsonify({"error": "Cross-origin null Origin rejected (CSRF protection)."}), 403
                        parsed_origin = urllib.parse.urlparse(origin_hdr)
                        origin_scheme = (parsed_origin.scheme or "").lower()
                        origin_host = _normalize_host_for_csrf(parsed_origin.netloc or "", origin_scheme)
                        if app.config.get("TRUST_PROXY_HOST"):
                            expected_scheme = (
                                request.headers.get("X-Forwarded-Proto") or origin_scheme or request.scheme or ""
                            )
                            expected_host = _normalize_host_for_csrf(
                                request.headers.get("X-Forwarded-Host") or request.host or "",
                                expected_scheme,
                            )
                        else:
                            expected_host = _normalize_host_for_csrf(
                                request.host or "",
                                request.scheme or origin_scheme,
                            )
                        if not origin_host or (expected_host and origin_host != expected_host):
                            return jsonify({"error": "Cross-origin request rejected (CSRF protection)."}), 403
                g.auth_context = ctx
                g.auth_token_reset = utils.set_auth_context(ctx)
            elif status == "unreachable":
                msg = "Unable to reach CISO Assistant to validate your session. Please retry shortly."
                if is_api_route:
                    return jsonify({"error": msg, "backend_unreachable": True}), 503
                return _render_signin_required_html(login_url, msg, status_code=503)
            else:
                msg = "Your CISO Assistant session has expired or is invalid. Please sign in again."
                if is_api_route:
                    return jsonify({"error": msg, "auth_required": True, "login_url": login_url}), 401
                if api_prefix:
                    return redirect(login_url, code=302)
                return _render_signin_required_html(login_url, msg, status_code=401)
        else:
            # No token presented: enforce session auth when in strict 'session' mode,
            # when proxied behind Caddy (X-Forwarded-Prefix set), on non-loopback requests,
            # or when no static API_TOKEN is configured.
            require_session = (
                mode == "session"
                or bool(api_prefix)
                or not _is_loopback_request()
                or not bool(utils.API_TOKEN)
            )
            if require_session:
                msg = "Authentication required. Please sign in to CISO Assistant."
                if is_api_route:
                    return jsonify({"error": msg, "auth_required": True, "login_url": login_url}), 401
                if api_prefix:
                    return redirect(login_url, code=302)
                return _render_signin_required_html(login_url, msg, status_code=401)

            # Local loopback fallback in 'auto' mode (dev / unit tests)
            g.auth_token_reset = utils.set_auth_context(None)

        # Enforce administrator role on local-server / global-admin endpoints
        ctx = g.auth_context
        endpoint = request.endpoint or ""
        allowed_methods = _ADMIN_ONLY_ENDPOINTS.get(endpoint)
        if allowed_methods and request.method in allowed_methods:
            if ctx is not None and not ctx.is_admin:
                return jsonify({
                    "error": "Administrator privileges in CISO Assistant are required for this action.",
                    "forbidden": True,
                }), 403

        return None

    @app.teardown_request
    def cleanup_auth_context(_exc=None):
        reset_tok = getattr(g, "auth_token_reset", None)
        if reset_tok is not None:
            utils.reset_auth_context(reset_tok)
            g.auth_token_reset = None

    @app.after_request
    def add_cache_headers(response):
        """Prevent browser caching so UI updates and user sessions never leak across accounts."""
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        return response

    # -----------------------------------------------------------------------
    # Healthcheck & Authentication Inspection / Logout Endpoints
    # -----------------------------------------------------------------------

    @app.route("/health")
    @app.route("/api/health")
    def health():
        """Unauthenticated liveness endpoint for Docker healthchecks and reverse proxies."""
        return jsonify({
            "status": "ok",
            "auth_mode": app.config.get("AUTH_MODE", "auto"),
        })

    @app.route("/api/auth/me")
    def api_auth_me():
        """Return the currently authenticated user, roles, and auth mode."""
        api_prefix = getattr(g, "api_prefix", "")
        user_info = _current_user_public_dict()
        return jsonify({
            "authenticated": True,
            "auth_mode": app.config.get("AUTH_MODE", "auto"),
            "sso_login": app.config.get("SSO_LOGIN", "false"),
            "auth_source": user_info.get("auth_source", "api_key"),
            "user": user_info,
            "login_url": _build_login_url(api_prefix),
            "logout_url": _build_logout_url(api_prefix),
        })

    @app.route("/api/auth/logout", methods=["POST"])
    def api_auth_logout():
        """Evict cached session validation and user-scoped caches before redirecting to CISO Assistant /logout."""
        api_prefix = getattr(g, "api_prefix", "")
        ctx = utils.get_auth_context()
        if ctx is not None:
            utils.evict_cached_token(ctx.token)
            utils.clear_get_all_results_cache(user_scope=f"user:{ctx.user_id}")
        invalidate_status_cache()
        return jsonify({
            "status": "ok",
            "logout_url": _build_logout_url(api_prefix),
            "login_url": _build_login_url(api_prefix),
        })

    # -----------------------------------------------------------------------
    # Web UI Page
    # -----------------------------------------------------------------------

    @app.route("/")
    def index():
        """Render main Web UI dashboard."""
        api_prefix = getattr(g, "api_prefix", "")
        user_info = _current_user_public_dict()
        return render_template(
            "index.html",
            base_url=utils.get_public_base_url(),
            target_folder=getattr(manager, "folder_name", None) or EXAMPLE_FOLDER_NAME,
            api_prefix=api_prefix,
            current_user=user_info,
            auth_mode=app.config.get("AUTH_MODE", "auto"),
            login_url=_build_login_url(api_prefix),
            logout_url=_build_logout_url(api_prefix),
        )

    # -----------------------------------------------------------------------
    # -----------------------------------------------------------------------
    # Status & Inventory Endpoints
    # -----------------------------------------------------------------------

    _status_cache: dict[str, dict[str, Any]] = {}
    _status_lock = threading.Lock()

    def invalidate_status_cache(all_users: bool = False):
        scope = utils.get_current_user_cache_scope()
        with _status_lock:
            if all_users:
                _status_cache.clear()
            else:
                _status_cache.pop(scope, None)

    if not hasattr(TASK_MANAGER, "_on_complete_callbacks"):
        TASK_MANAGER._on_complete_callbacks = []
    TASK_MANAGER._on_complete_callbacks.append(lambda _tid, _st: invalidate_status_cache(all_users=True))

    def _resolve_workspace_yaml_path(raw_path: Any) -> tuple[Path | None, str | None]:
        """Validate that raw_path is a string confined within YML/ or test_data/."""
        if not isinstance(raw_path, str) or not raw_path.strip():
            return None, "Invalid 'yaml_path': expected a non-empty string."
        workspace_root = Path.cwd().resolve()
        allowed_roots = [(workspace_root / "YML").resolve(), (workspace_root / "test_data").resolve()]
        candidate = Path(raw_path.strip())
        resolved = (candidate if candidate.is_absolute() else (workspace_root / candidate)).resolve()
        if not any(resolved.is_relative_to(root) for root in allowed_roots):
            return None, "Path must be located inside the workspace YML/ or test_data/ directory."
        return resolved, None

    @app.route("/api/status")
    def api_status():
        """Retrieve deployment status across all applications scoped to the authenticated user."""
        target_folder = getattr(manager, "folder_name", None) or EXAMPLE_FOLDER_NAME
        raw_wait = request.args.get("wait", "0.0")
        try:
            wait_sec = float(raw_wait)
        except (TypeError, ValueError):
            return jsonify({"error": f"Invalid 'wait' query parameter: '{raw_wait}'."}), 400
        wait_sec = max(0.0, min(wait_sec, 10.0))
        force = request.args.get("refresh", "").lower() in ("1", "true")
        cache_scope = utils.get_current_user_cache_scope()
        user_info = _current_user_public_dict()

        now = time.time()
        with _status_lock:
            cached_entry = _status_cache.get(cache_scope)
            if not force and wait_sec == 0 and cached_entry and cached_entry.get("data") and (now - cached_entry["time"] < 4.0):
                return jsonify(cached_entry["data"])

        connected, conn_msg = manager.test_connection()
        if not connected:
            return jsonify({
                "connected": False,
                "message": conn_msg,
                "base_url": utils.get_public_base_url(),
                "folder_name": target_folder,
                "current_user": user_info,
                "applications": [],
                "existing_apps": [],
                "installed_frameworks": [],
                "available_frameworks": manager.get_available_frameworks(installed_only=False),
                "catalog_frameworks": FRAMEWORK_CATALOG,
                "catalog": manager.get_example_applications(),
                "domains": [],
                "summary": {
                    "total_catalog": len(manager.get_example_applications()),
                    "total_domains": 0,
                    "deployed": 0,
                    "completed_audits": 0,
                    "total_risks": 0,
                    "total_controls": 0,
                    "total_findings": 0,
                },
            })

        if wait_sec > 0:
            time.sleep(wait_sec)

        status_list = manager.get_status(wait_seconds=0)
        installed_fws = manager.get_installed_frameworks()
        catalog_apps = manager.get_example_applications()

        # Query all existing applications (Perimeters, Primary Assets, Entities) in CISO Assistant
        existing_apps_list = []
        try:
            if hasattr(manager, "list_existing_applications"):
                raw_existing = manager.list_existing_applications(force_reload=False)
                if isinstance(raw_existing, list):
                    existing_apps_list = raw_existing
        except Exception as e:
            LOGGER.warning(f"Error querying existing applications: {e}")

        # Query all organizational domains in CISO Assistant
        domains_list = []
        try:
            raw_domains = manager.get_domains()
            domains_list = [
                {
                    "id": d.get_id(),
                    "name": d.get_name(),
                    "description": getattr(d, "get_description", lambda: "")(),
                    "parent_folder": getattr(d, "get_parent_folder", lambda: None)(),
                }
                for d in raw_domains
            ]
        except Exception as e:
            LOGGER.warning(f"Error querying domains: {e}")

        # Compute aggregate metrics
        deployed_apps = [s for s in status_list if s.get("exists")]
        completed_audits = sum(
            1 for s in deployed_apps
            if s.get("audit_answered")
            and (s.get("audit_completion_pct", 0) >= 100 or s.get("compliance_status") == "completed")
        )
        partial_audits = sum(
            1 for s in deployed_apps
            if s.get("answered_requirements_count", 0) > 0 and s.get("audit_completion_pct", 0) < 100
        )
        total_risks = sum(s.get("risk_scenarios_count", 0) for s in deployed_apps)
        total_controls = sum(s.get("applied_controls_count", 0) for s in deployed_apps)
        total_findings = sum(s.get("findings_count", 0) for s in deployed_apps)

        payload = {
            "connected": True,
            "message": conn_msg,
            "base_url": utils.get_public_base_url(),
            "folder_name": target_folder,
            "current_user": user_info,
            "applications": status_list,
            "existing_apps": existing_apps_list,
            "installed_frameworks": installed_fws,
            "available_frameworks": manager.get_available_frameworks(installed_only=False),
            "catalog_frameworks": FRAMEWORK_CATALOG,
            "catalog": catalog_apps,
            "domains": domains_list,
            "summary": {
                "total_catalog": len(catalog_apps),
                "total_domains": len(domains_list),
                "deployed": len(deployed_apps),
                "completed_audits": completed_audits,
                "partial_audits": partial_audits,
                "total_risks": total_risks,
                "total_controls": total_controls,
                "total_findings": total_findings,
            },
        }
        with _status_lock:
            _status_cache[cache_scope] = {"time": time.time(), "data": payload}
        return jsonify(payload)

    @app.route("/api/domains", methods=["GET", "POST"])
    def api_domains():
        """Retrieve or create organizational domains/folders in CISO Assistant."""
        if request.method == "POST":
            payload = request.get_json(silent=True)
            if payload is None:
                payload = {}
            if not isinstance(payload, dict):
                return jsonify({"error": "Invalid JSON body: expected an object."}), 400
            name = (payload.get("name") or "").strip()
            description = (payload.get("description") or "").strip() or None
            parent_domain = (payload.get("parent_domain") or "").strip() or None

            if not name:
                return jsonify({"error": "Domain name is required."}), 400

            def _create_job():
                print(f"---> Creating organizational domain '{name}' in CISO Assistant...")
                res = manager.create_domain(
                    name=name,
                    description=description,
                    parent_folder_id=parent_domain,
                    create_iam_groups=True,
                )
                if res is None:
                    raise RuntimeError(f"Failed to create domain '{name}' (empty API response).")
                if isinstance(res, dict) and res.get("error"):
                    raise RuntimeError(res.get("details") or res.get("error"))
                dom_id = res.get("id") if isinstance(res, dict) else (res.get_id() if hasattr(res, "get_id") else str(res))
                print(f"     [OK] Domain Created: {name} (ID: {dom_id})")
                return res

            task_id = TASK_MANAGER.create_task(f"Create Domain '{name}'", _create_job)
            return jsonify({"task_id": task_id, "message": f"Creation of domain '{name}' started."})

        # GET: List all domains
        connected, _ = manager.test_connection()
        if not connected:
            return jsonify({"domains": [], "connected": False})

        domains = manager.get_domains()
        return jsonify({
            "connected": True,
            "domains": [
                {
                    "id": d.get_id(),
                    "name": d.get_name(),
                    "description": getattr(d, "get_description", lambda: "")(),
                    "parent_folder": getattr(d, "get_parent_folder", lambda: None)(),
                }
                for d in domains
            ],
        })

    @app.route("/api/frameworks")
    def api_frameworks():
        """Retrieve installed and catalog frameworks."""
        installed = manager.get_installed_frameworks()
        available = manager.get_available_frameworks(installed_only=False)
        return jsonify({
            "installed": installed,
            "catalog": FRAMEWORK_CATALOG,
            "available": available,
        })

    @app.route("/api/frameworks/stored")
    def api_frameworks_stored():
        """Retrieve stored libraries available in CISO Assistant's built-in catalog."""
        query = request.args.get("query")
        loaded_only = request.args.get("loaded_only", "").lower() in ("true", "1")
        unloaded_only = request.args.get("unloaded_only", "").lower() in ("true", "1")
        libs = manager.list_stored_libraries(query=query, loaded_only=loaded_only, unloaded_only=unloaded_only)
        return jsonify(libs)

    @app.route("/api/frameworks/load", methods=["POST"])
    def api_framework_load():
        """Load a framework with automated pre-operation backup of existing data."""
        payload = request.get_json() or {}
        target = payload.get("target")
        if not target:
            return jsonify({"error": "Missing 'target' parameter (local file path or stored library identifier)."}), 400

        backup_first = payload.get("backup_first", True)
        backup_type = payload.get("backup_type", "snapshot")
        force_reload = payload.get("force_reload", False)

        def _job():
            print(f"Loading framework '{target}' (backup_first={backup_first}, backup_type='{backup_type}', force_reload={force_reload})...")
            res = manager.load_framework(
                target=target,
                backup_first=backup_first,
                backup_type=backup_type,
                force_reload=force_reload,
            )
            if isinstance(res, dict) and res.get("success") is False:
                raise RuntimeError(res.get("error") or res.get("message") or f"Failed to load framework '{target}'.")
            b = res.get("backup", {})
            if b.get("backup_created"):
                print(f"[BACKUP] Pre-operation backup saved: {b.get('filename')} ({b.get('size_formatted')})")
            print(f"[SUCCESS] {res.get('message', 'Framework loaded successfully.')}")
            return res

        task_id = TASK_MANAGER.create_task(f"Load Framework: {target}", _job)
        return jsonify({"task_id": task_id, "message": f"Framework load started: {target}"})

    @app.route("/api/frameworks/unload", methods=["POST"])
    def api_framework_unload():
        """Unload an active framework with optional pre-operation backup."""
        payload = request.get_json() or {}
        target = payload.get("target")
        if not target:
            return jsonify({"error": "Missing 'target' parameter."}), 400

        backup_first = payload.get("backup_first", False)
        backup_type = payload.get("backup_type", "snapshot")

        def _job():
            print(f"Unloading framework '{target}' (backup_first={backup_first})...")
            res = manager.unload_framework(
                identifier=target,
                backup_first=backup_first,
                backup_type=backup_type,
            )
            if isinstance(res, dict) and res.get("success") is False:
                raise RuntimeError(res.get("error") or res.get("message") or f"Failed to unload framework '{target}'.")
            print(f"[SUCCESS] {res.get('message', 'Framework unloaded.')}")
            return res

        task_id = TASK_MANAGER.create_task(f"Unload Framework: {target}", _job)
        return jsonify({"task_id": task_id, "message": f"Framework unload started: {target}"})

    @app.route("/api/catalog")
    def api_catalog():
        """Retrieve pre-configured application portfolio catalog."""
        return jsonify(manager.get_example_applications())

    # -----------------------------------------------------------------------
    # Task Management & Log Streaming Endpoints
    # -----------------------------------------------------------------------

    @app.route("/api/tasks")
    def api_tasks():
        """List active and recent background tasks visible to the current user."""
        viewer_id, is_admin = _current_viewer()
        return jsonify(TASK_MANAGER.list_tasks(viewer_id=viewer_id, is_admin=is_admin))

    @app.route("/api/tasks/<task_id>")
    def api_task_status(task_id: str):
        """Get status and logs for a specific task."""
        try:
            offset = int(request.args.get("offset", 0))
            if offset < 0:
                raise ValueError("offset must be >= 0")
        except (ValueError, TypeError):
            return jsonify({"error": "Invalid 'offset' query parameter; expected a non-negative integer."}), 400
        viewer_id, is_admin = _current_viewer()
        info = TASK_MANAGER.get_task(task_id, viewer_id=viewer_id, is_admin=is_admin)
        if not info:
            abort(404, description=f"Task '{task_id}' not found.")

        # Return only new logs starting from offset
        logs_slice = info["logs"][offset:]
        return jsonify({
            "id": info["id"],
            "name": info["name"],
            "status": info["status"],
            "owner_email": info.get("owner_email") or "",
            "queued_at": info.get("queued_at"),
            "started_at": info["started_at"],
            "finished_at": info["finished_at"],
            "logs": logs_slice,
            "total_logs": len(info["logs"]),
            "result": info["result"],
            "error": info["error"],
            "queue_position": info.get("queue_position"),
        })

    @app.route("/api/tasks/<task_id>/stream")
    def api_task_stream(task_id: str):
        """Server-Sent Events (SSE) stream for live task log output."""
        viewer_id, is_admin = _current_viewer()
        task_info = TASK_MANAGER.tasks.get(task_id)
        if not task_info or not TASK_MANAGER.can_access_task(task_info, viewer_id=viewer_id, is_admin=is_admin):
            abort(404, description="Task not found")

        def event_generator():
            sent_idx = 0
            while True:
                with TASK_MANAGER._lock:
                    logs = list(task_info["logs"])
                    status = task_info["status"]
                    result = task_info["result"]
                    error = task_info["error"]
                    q_pos = TASK_MANAGER.get_queue_position(task_id)

                while sent_idx < len(logs):
                    line = logs[sent_idx]
                    yield f"data: {json.dumps({'line': line, 'index': sent_idx, 'status': status, 'queue_position': q_pos})}\n\n"
                    sent_idx += 1

                if status in ("completed", "failed", "cancelled"):
                    yield f"data: {json.dumps({'done': True, 'status': status, 'result': result, 'error': error})}\n\n"
                    break

                if not logs:
                    yield f"data: {json.dumps({'status': status, 'queue_position': q_pos})}\n\n"

                time.sleep(0.2)

        return Response(
            event_generator(),
            mimetype="text/event-stream",
            headers={"X-Accel-Buffering": "no"},
        )

    @app.route("/api/queue")
    def api_queue():
        """Retrieve current background task queue status and pending items visible to the current user."""
        viewer_id, is_admin = _current_viewer()
        return jsonify(TASK_MANAGER.get_queue_status(viewer_id=viewer_id, is_admin=is_admin))

    @app.route("/api/queue/clear", methods=["POST"])
    def api_queue_clear():
        """Clear pending tasks from the queue (own tasks for non-admins, all for admins)."""
        viewer_id, is_admin = _current_viewer()
        cleared = TASK_MANAGER.clear_queue(viewer_id=viewer_id, is_admin=is_admin)
        return jsonify({"cleared": cleared, "message": f"Cleared {cleared} pending task(s) from queue."})

    # -----------------------------------------------------------------------
    # Provisioning Endpoints
    # -----------------------------------------------------------------------

    @app.route("/api/provision/all", methods=["POST"])
    def api_provision_all():
        """Provision all 12 example applications in CISO Assistant."""
        payload = request.get_json() or {}
        target_domain = payload.get("domain")

        def _job():
            example_apps = manager.get_example_applications()
            print(f"Creating all {len(example_apps)} example applications in CISO Assistant...")
            results = []
            for app_entry in example_apps:
                app_fw_ref = app_entry.get("framework_ref")
                app_fw_name = app_entry.get("framework_name")
                matching_fw = manager.find_target_framework(app_fw_ref or app_fw_name)
                if not matching_fw:
                    print(f"---> [SKIPPED] {app_entry['label']}: Framework '{app_fw_name}' ({app_fw_ref}) not installed.")
                    continue

                print(f"\n---> Provisioning {app_entry['label']} (Framework: {matching_fw.get_name()})...")
                try:
                    res = manager.create_example_application(
                        app_entry["id"],
                        framework_ref_or_name=app_fw_ref,
                        domain_name=target_domain,
                    )
                    print(f"     [OK] Domain: {res.get('domain_name')}")
                    print(f"     [OK] Compliance Assessment: {res.get('compliance_assessment_name')}")
                    print(f"     [OK] Answers Imported: {res.get('answers_updated')}")
                    print(f"     [OK] Risk Scenarios: {res.get('scenarios_created')}")
                    print(f"     [OK] Controls Linked: {res.get('existing_controls_linked', 0)} active, {res.get('planned_controls_linked', 0)} planned")
                    print(f"     [OK] Findings: {res.get('findings_count', 0)}")
                    results.append({"app": app_entry["name"], "status": "success", "data": res})
                except Exception as e:
                    print(f"     [FAILED] Error creating {app_entry['name']}: {e}")
                    results.append({"app": app_entry["name"], "status": "failed", "error": str(e)})

            print("\n[SUCCESS] Completed provisioning of example applications.")
            return {"results": results, "count": len(results)}

        task_id = TASK_MANAGER.create_task("Provision All Example Applications", _job)
        return jsonify({"task_id": task_id, "message": "Provisioning started."})

    @app.route("/api/provision/app", methods=["POST"])
    def api_provision_app():
        """Provision a single example application."""
        payload = request.get_json() or {}
        app_id = payload.get("app_id") or payload.get("name")
        target_fw = payload.get("framework")
        target_domain = payload.get("domain")

        if not app_id:
            return jsonify({"error": "Missing 'app_id' in request."}), 400

        app_spec = manager.find_example_application(app_id)
        if not app_spec:
            return jsonify({"error": f"Application '{app_id}' not found in catalog."}), 404

        fw_ref = target_fw or app_spec.get("framework_ref")

        def _job():
            matching_fw = manager.find_target_framework(fw_ref)
            fw_display = matching_fw.get_name() if matching_fw and hasattr(matching_fw, "get_name") else (str(matching_fw) if matching_fw else "Default")
            print(f"---> Provisioning {app_spec['label']} in CISO Assistant (Framework: {fw_display})...")
            res = manager.create_example_application(
                app_spec["id"],
                framework_ref_or_name=fw_ref,
                domain_name=target_domain,
            )
            print(f"     [OK] Domain: {res.get('domain_name')}")
            print(f"     [OK] Representative User: {res.get('user_email')}")
            print(f"     [OK] Perimeter: {res.get('perimeter_id')}")
            print(f"     [OK] Answers: {res.get('answers_updated')}")
            print(f"     [OK] Scenarios: {res.get('scenarios_created')}")
            print(f"     [OK] Controls: {res.get('existing_controls_linked', 0)} active, {res.get('planned_controls_linked', 0)} planned")
            print(f"     [OK] Findings: {res.get('findings_count', 0)}")
            return res

        task_id = TASK_MANAGER.create_task(f"Provision {app_spec['name']}", _job)
        return jsonify({"task_id": task_id, "message": f"Provisioning {app_spec['name']} started."})

    # -----------------------------------------------------------------------
    # Existing Applications Discovery & Audit Creation Endpoints
    # -----------------------------------------------------------------------

    @app.route("/api/existing-apps", methods=["GET"])
    def api_existing_apps():
        """List all existing applications (Perimeters, Primary Assets, Entities) in CISO Assistant."""
        force = request.args.get("refresh", "").lower() in ("1", "true")
        try:
            apps = manager.list_existing_applications(force_reload=force) if hasattr(manager, "list_existing_applications") else []
            if not isinstance(apps, list):
                apps = []
            return jsonify({"applications": apps})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    # -----------------------------------------------------------------------
    # Interactive Audit Demo Intake Endpoint (Feature 4)
    # -----------------------------------------------------------------------

    def _handle_audit_creation(default_existing_app: bool = False):
        """Create an unanswered compliance audit for a new or existing application."""
        payload = request.get_json() or {}
        existing_app = bool(payload.get("existing_app", default_existing_app))
        raw_app_name = (payload.get("app_name") or "").strip()
        if existing_app:
            if not raw_app_name:
                return jsonify({"error": "An existing application name ('app_name') is required."}), 400
            app_name = raw_app_name
        else:
            app_name = raw_app_name or "App-Audit-Demo"

        audit_name = (payload.get("audit_name") or "").strip() or None
        create_new_audit = bool(payload.get("create_new_audit", False))
        user_email = (payload.get("respondent_email") or payload.get("user_email") or "").strip()
        control_owner_email = (payload.get("control_owner_email") or payload.get("owner_email") or "").strip() or None
        risk_approver_email = (
            payload.get("risk_approver_email")
            or payload.get("approver_email")
            or payload.get("ciso_email")
            or ""
        ).strip() or None
        risk_approver_role = (payload.get("risk_approver_role") or "ciso").strip().lower()
        first_name = (payload.get("first_name") or "").strip()
        last_name = (payload.get("last_name") or "").strip()
        is_third_party = bool(payload.get("is_third_party", False))
        framework = (payload.get("framework") or "").strip()
        target_domain = payload.get("domain")

        if not user_email or "@" not in user_email:
            return jsonify({"error": "A valid respondent 'user_email' is required."}), 400
        if control_owner_email and "@" not in control_owner_email:
            return jsonify({"error": "If provided, 'control_owner_email' must be a valid email address."}), 400
        if risk_approver_email and "@" not in risk_approver_email:
            return jsonify({"error": "If provided, 'risk_approver_email' must be a valid email address."}), 400
        if risk_approver_email and risk_approver_role not in {"approver", "ciso", "global_ciso"}:
            return jsonify({"error": "Invalid 'risk_approver_role'. Expected 'ciso', 'approver', or 'global_ciso'."}), 400

        # Check installed frameworks before initiating audit task
        installed_fws = manager.get_installed_frameworks()
        if not installed_fws:
            return jsonify({
                "error": "No compliance frameworks are currently installed in CISO Assistant. Cannot create audit demonstration. Please import or load a framework first."
            }), 400

        # Resolve target framework: if specified, verify it is installed; if not, use default or first installed
        if framework:
            matching_fw = manager.find_target_framework(framework)
            if not matching_fw:
                installed_names = ", ".join(f"'{f.get('name')}' ({f.get('ref_id')})" for f in installed_fws)
                return jsonify({
                    "error": f"Framework '{framework}' is not installed in CISO Assistant. Available installed frameworks: {installed_names}"
                }), 400
            target_fw_ref = framework
        else:
            default_fw = manager.find_target_framework(None)
            if default_fw:
                target_fw_ref = (
                    getattr(default_fw, "json_object", {}).get("ref_id")
                    or default_fw.get_name()
                )
            else:
                target_fw_ref = installed_fws[0].get("ref_id") or installed_fws[0].get("name")

        implementation_groups = payload.get("implementation_groups")
        if implementation_groups is not None and not isinstance(implementation_groups, list):
            implementation_groups = [str(implementation_groups)]

        def _job():
            owner_note = f", control owner='{control_owner_email}'" if control_owner_email else ""
            action_verb = "Creating audit for existing application" if existing_app else "Provisioning application"
            print(f"---> {action_verb} '{app_name}' (respondent='{user_email}'{owner_note}, Framework: {target_fw_ref})...")
            call_kwargs = {
                "app_name": app_name,
                "user_email": user_email,
                "first_name": first_name,
                "last_name": last_name,
                "is_third_party": is_third_party,
                "framework_ref_or_name": target_fw_ref,
                "domain_name": target_domain,
                "implementation_groups": implementation_groups,
            }
            if control_owner_email:
                call_kwargs["control_owner_email"] = control_owner_email
            if risk_approver_email:
                call_kwargs["risk_approver_email"] = risk_approver_email
                call_kwargs["risk_approver_role"] = risk_approver_role
            if existing_app:
                call_kwargs["existing_app"] = True
            if audit_name:
                call_kwargs["audit_name"] = audit_name
            if create_new_audit:
                call_kwargs["create_new_audit"] = True
            res = manager.create_application_for_audit(**call_kwargs)
            invalidate_status_cache()
            print(f"     [OK] Application: {res.get('app_name')} (Reused Existing: {res.get('reused_existing_app', False)})")
            print(f"     [OK] Domain: {res.get('domain_name')}")
            print(f"     [OK] Respondent: {res.get('user_email')} (User Created: {res.get('user_created')})")
            if res.get("control_owner_email"):
                print(f"     [OK] Control Owner: {res.get('control_owner_email')} (User Created: {res.get('control_owner_created', False)})")
            if res.get("risk_approver_email"):
                added_str = ", ".join(res.get("risk_approver_added_groups") or []) or "already granted"
                print(
                    f"     [OK] Risk Approver / CISO: {res.get('risk_approver_email')} "
                    f"(role={res.get('risk_approver_role')}, groups={added_str})"
                )
            print(f"     [OK] Perimeter: {res.get('perimeter_id')}")
            print(f"     [OK] Assessment: {res.get('compliance_assessment_name')}")
            print(f"     [OK] Assignment: {res.get('assignment_id')}")
            if res.get("selected_implementation_groups"):
                print(f"     [OK] Implementation Groups: {res.get('selected_implementation_groups')}")
            print("Questionnaire is in initial UNANSWERED (0%) state ready for respondent input.")
            return res

        task_title = f"Create Audit for '{app_name}'" if existing_app else f"Create Audit Demo '{app_name}'"
        task_id = TASK_MANAGER.create_task(task_title, _job)
        msg = "Audit creation for existing application started." if existing_app else "Audit demo creation started."
        return jsonify({"task_id": task_id, "message": msg})

    @app.route("/api/audit-demo", methods=["POST"])
    def api_audit_demo():
        """Create an unanswered application audit demo assigned to a user."""
        return _handle_audit_creation(default_existing_app=False)

    @app.route("/api/audits/existing-app", methods=["POST"])
    def api_audit_existing_app():
        """Create and assign a compliance audit for an existing application in CISO Assistant."""
        return _handle_audit_creation(default_existing_app=True)

    @app.route("/api/frameworks/<path:framework_ref>/implementation-groups")
    def api_framework_implementation_groups(framework_ref: str):
        """Retrieve available implementation groups for a framework."""
        dep_info = manager.determine_implementation_groups_triggered_by_others(framework_ref)
        return jsonify({
            "framework": framework_ref,
            "implementation_groups": dep_info.get("all_groups", []),
            "always_selectable_groups": dep_info.get("always_selectable_groups", []),
            "hidden_groups": dep_info.get("hidden_groups", []),
            "triggered_groups": dep_info.get("triggered_groups", []),
            "visible_groups": dep_info.get("visible_groups", []),
            "dependency_map": dep_info.get("dependency_map", {}),
            "summary": dep_info.get("summary", {}),
        })

    @app.route("/api/audits/<path:app_name>/implementation-groups", methods=["GET", "POST", "PATCH"])
    def api_audit_implementation_groups(app_name: str):
        """Inspect or update implementation groups for an audit."""
        if request.method == "GET":
            try:
                info = manager.get_audit_implementation_groups(app_name)
                return jsonify(info)
            except ValueError as e:
                return jsonify({"error": str(e)}), 404
            except Exception as e:
                return jsonify({"error": str(e)}), 500

        payload = request.get_json() or {}
        groups = payload.get("groups", [])
        mode = payload.get("mode", "add")
        if not isinstance(groups, list):
            return jsonify({"error": "'groups' must be a list of implementation group names or IDs."}), 400

        select_kwargs = {}
        if "sync_existing_assignments" in payload:
            select_kwargs["sync_existing_assignments"] = payload["sync_existing_assignments"]

        try:
            info = manager.select_audit_implementation_groups(
                app_name,
                groups=groups,
                mode=mode,
                **select_kwargs
            )
            invalidate_status_cache()
            return jsonify({
                "message": f"Successfully updated implementation groups for '{app_name}'.",
                "data": info,
            })
        except ValueError as e:
            return jsonify({"error": str(e)}), 404
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @app.route("/api/audits/<path:app_name>/assign-implementation-groups", methods=["POST"])
    def api_audit_assign_implementation_groups(app_name: str):
        """Assign triggered or specified implementation groups to a respondent and start the assignment."""
        payload = request.get_json() or {}
        assignments_data = payload.get("assignments")
        start = payload.get("start", True)

        try:
            if assignments_data and isinstance(assignments_data, list):
                # Multiple or per-track assignments requested
                results = []
                total_reqs = 0
                assigned_users = []
                for item in assignments_data:
                    item_groups = item.get("groups")
                    if isinstance(item_groups, str):
                        item_groups = [item_groups]
                    if not item_groups:
                        continue
                    item_email = item.get("user_email") or item.get("email")
                    item_first = item.get("first_name")
                    item_last = item.get("last_name")
                    item_start = item.get("start", start)
                    res = manager.assign_audit_implementation_groups(
                        app_name,
                        groups=item_groups,
                        user_email=item_email,
                        first_name=item_first,
                        last_name=item_last,
                        start=item_start,
                    )
                    results.append(res)
                    total_reqs += res.get("assigned_requirements_count", 0)
                    user_disp = res.get("assigned_user") or item_email or "respondent"
                    if user_disp not in assigned_users:
                        assigned_users.append(user_disp)

                invalidate_status_cache()
                return jsonify({
                    "success": True,
                    "message": f"Successfully created {len(results)} assignment(s) for {', '.join(assigned_users)} ({total_reqs} requirements in progress).",
                    "data": {
                        "results": results,
                        "assignments_count": len(results),
                        "assigned_requirements_count": total_reqs,
                        "assigned_users": assigned_users,
                    },
                })
            else:
                groups = payload.get("groups")
                if groups is not None and not isinstance(groups, list):
                    return jsonify({"error": "'groups' must be a list of implementation group names or IDs."}), 400
                user_email = payload.get("user_email") or payload.get("email")
                first_name = payload.get("first_name")
                last_name = payload.get("last_name")
                res = manager.assign_audit_implementation_groups(
                    app_name,
                    groups=groups,
                    user_email=user_email,
                    first_name=first_name,
                    last_name=last_name,
                    start=start,
                )
                invalidate_status_cache()
                return jsonify({
                    "success": True,
                    "message": f"Successfully assigned implementation groups to {res.get('assigned_user')}.",
                    "data": res,
                })
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        except Exception as e:
            LOGGER.error(f"Error assigning implementation groups: {e}")
            return jsonify({"error": str(e)}), 500

    # -----------------------------------------------------------------------
    # Dynamic Risk & Controls Generator Endpoint (Feature 5)
    # -----------------------------------------------------------------------

    @app.route("/api/generate-risks", methods=["POST"])
    def api_generate_risks():
        """Generate Applied Controls and Risk Scenarios for an application."""
        payload = request.get_json() or {}
        app_name = (payload.get("app_name") or "").strip()
        answers_source = payload.get("answers_source", "live")  # live, profile, custom
        profile_id = payload.get("profile_id")
        custom_yaml_path = payload.get("custom_yaml_path")
        custom_yaml_content = payload.get("custom_yaml_content")

        if not app_name:
            return jsonify({"error": "Missing 'app_name' parameter."}), 400

        # Determine answers YAML file path if applicable
        resolved_yaml = None
        temp_yaml_to_cleanup = None
        if answers_source == "profile" and profile_id:
            ex_app = manager.find_example_application(profile_id)
            if ex_app and ex_app.get("yaml_path"):
                resolved_yaml = ex_app["yaml_path"]
        elif answers_source == "custom":
            if custom_yaml_content:
                import tempfile
                with tempfile.NamedTemporaryFile(mode="w", suffix=".yml", delete=False, encoding="utf-8") as tf:
                    tf.write(custom_yaml_content)
                    temp_yaml_to_cleanup = Path(tf.name)
                resolved_yaml = str(temp_yaml_to_cleanup)
            elif custom_yaml_path is not None:
                safe_path, path_err = _resolve_workspace_yaml_path(custom_yaml_path)
                if path_err:
                    return jsonify({"error": path_err}), 400
                if safe_path and safe_path.exists():
                    resolved_yaml = str(safe_path)

        def _job():
            try:
                print(f"---> Generating controls and risk scenarios for '{app_name}'...")
                if resolved_yaml:
                    print(f"     Source Answers: {resolved_yaml}")
                else:
                    print("     Source Answers: Live answers submitted in CISO Assistant UI")

                res = manager.generate_controls_and_risks_for_application(
                    app_name,
                    yaml_path=resolved_yaml,
                )
                print(f"     [OK] Applied Controls Created: {res.get('applied_controls_count', 0)}")
                print(f"     [OK] Risk Scenarios Created:   {res.get('scenarios_created', 0)}")
                print(f"     [OK] Controls Linked:          {res.get('existing_controls_linked', 0)} active, {res.get('planned_controls_linked', 0)} planned")
                print(f"     [OK] Audit Findings Generated: {res.get('findings_count', 0)}")
                return res
            finally:
                if temp_yaml_to_cleanup is not None:
                    with contextlib.suppress(OSError):
                        temp_yaml_to_cleanup.unlink(missing_ok=True)

        task_id = TASK_MANAGER.create_task(f"Generate Risks & Controls for {app_name}", _job)
        return jsonify({"task_id": task_id, "message": "Risk and control generation started."})

    # -----------------------------------------------------------------------
    # Design-Phase Controls Checklist & Evaluation Endpoints
    # -----------------------------------------------------------------------

    @app.route("/api/sbd-governance-mode", methods=["GET", "POST"])
    def api_sbd_governance_mode():
        """Read or update the active Security by Design governance operating model."""
        if request.method == "GET":
            try:
                return jsonify(manager.get_governance_mode())
            except Exception as exc:
                return jsonify({"error": str(exc)}), 500
        payload = request.get_json() or {}
        mode = str(payload.get("governance_mode") or payload.get("mode") or "").strip()
        if not mode:
            return jsonify({"error": "Missing 'governance_mode' parameter."}), 400
        try:
            return jsonify(manager.set_governance_mode(mode))
        except ValueError as ve:
            return jsonify({"error": str(ve)}), 400
        except Exception as exc:
            return jsonify({"error": str(exc)}), 500

    @app.route("/api/design-controls", methods=["POST"])
    def api_design_controls():
        """Extract applicable controls for a design-phase app and provision them in 'to_do' status."""
        payload = request.get_json() or {}
        app_name = str(payload.get("app_name", "")).strip()
        framework = str(payload.get("framework") or "").strip() or None
        raw_groups = payload.get("implementation_groups")
        if isinstance(raw_groups, str):
            groups = [g.strip() for g in raw_groups.split(",") if g.strip()] or None
        elif isinstance(raw_groups, list):
            groups = [str(g).strip() for g in raw_groups if str(g).strip()] or None
        else:
            groups = None
        eta = str(payload.get("eta") or "").strip() or None
        owner_email = str(payload.get("control_owner_email") or payload.get("owner_email") or "").strip() or None
        governance_mode = str(payload.get("governance_mode") or "").strip() or None

        if not app_name:
            return jsonify({"error": "Missing 'app_name' parameter."}), 400

        def _job():
            print(f"---> Provisioning design-phase controls ('to_do') for '{app_name}'...")
            call_kwargs: dict[str, Any] = {
                "app_name": app_name,
                "framework_ref_or_name": framework,
                "implementation_groups": groups,
                "eta": eta,
                "owner_email": owner_email,
            }
            if governance_mode:
                call_kwargs["governance_mode"] = governance_mode
            res = manager.provision_design_phase_controls(**call_kwargs)
            print(f"     [OK] Framework:              {res.get('framework')}")
            if res.get("governance_mode"):
                print(f"     [OK] Governance Mode:        {res.get('governance_mode')}")
            print(f"     [OK] Implementation Groups:  {', '.join(res.get('implementation_groups', [])) or 'None'}")
            print(f"     [OK] Applicable Controls:    {res.get('total_applicable', 0)}")
            print(f"     [OK] Newly Created (to_do):  {res.get('created_count', 0)}")
            print(f"     [OK] Already Existing:       {res.get('existing_count', 0)}")
            if res.get("status_counts"):
                breakdown = ", ".join(f"{k}={v}" for k, v in sorted(res["status_counts"].items()))
                print(f"     [OK] Status Breakdown:       {breakdown}")
            if res.get("commitment_counts"):
                c_breakdown = ", ".join(f"{k}={v}" for k, v in sorted(res["commitment_counts"].items()) if v)
                if c_breakdown:
                    print(f"     [OK] Commitment Breakdown:   {c_breakdown}")
            return res

        task_id = TASK_MANAGER.create_task(f"Provision Design Controls for {app_name}", _job)
        return jsonify({"task_id": task_id, "message": "Design-phase control provisioning started."})

    @app.route("/api/design-commitments/<path:app_name>", methods=["GET"])
    def api_design_commitments_get(app_name: str):
        """Synchronous read-only Gate 1 (Design Commitment Gate) summary and per-control commitment list."""
        app_name_clean = str(app_name or "").strip()
        framework = str(request.args.get("framework") or "").strip() or None
        as_of_date = str(request.args.get("as_of_date") or "").strip() or None
        governance_mode = str(request.args.get("governance_mode") or "").strip() or None
        include_details_arg = request.args.get("include_details", "true")
        include_details = str(include_details_arg).strip().lower() not in ("0", "false", "no")
        if not app_name_clean:
            return jsonify({"error": "Missing 'app_name' parameter."}), 400
        if as_of_date:
            from datetime import date as _date
            try:
                _date.fromisoformat(as_of_date[:10])
            except ValueError:
                return jsonify({"error": f"Invalid 'as_of_date' value '{as_of_date}'. Expected YYYY-MM-DD."}), 400
        try:
            call_kwargs: dict[str, Any] = {
                "app_name": app_name_clean,
                "framework_ref_or_name": framework,
                "as_of_date": as_of_date,
                "include_details": include_details,
            }
            if governance_mode:
                call_kwargs["governance_mode"] = governance_mode
            res = manager.get_design_commitments(**call_kwargs)
            return jsonify(res)
        except ValueError as ve:
            msg = str(ve)
            status_code = 404 if "not found" in msg.lower() else 400
            return jsonify({"error": msg}), status_code
        except Exception as exc:
            return jsonify({"error": str(exc)}), 500

    @app.route("/api/design-commitments", methods=["POST"])
    def api_design_commitments_update():
        """Update commitment state and/or status/ETA for one, several, or all design controls."""
        payload = request.get_json() or {}
        app_name = str(payload.get("app_name", "")).strip()
        if not app_name:
            return jsonify({"error": "Missing 'app_name' parameter."}), 400

        updates = payload.get("updates")
        raw_cids = payload.get("control_ids")
        if isinstance(raw_cids, str):
            control_ids = [c.strip() for c in raw_cids.split(",") if c.strip()] or None
        elif isinstance(raw_cids, list):
            control_ids = [str(c).strip() for c in raw_cids if str(c).strip()] or None
        else:
            control_ids = None

        commitment_state = str(payload.get("commitment_state") or "").strip().lower() or None
        status_val = str(payload.get("status") or "").strip().lower() or None
        not_applicable = payload.get("not_applicable")
        if not_applicable is not None:
            not_applicable = bool(not_applicable)
        eta = payload.get("eta")
        if isinstance(eta, str):
            eta = eta.strip()
        commitment_notes = payload.get("commitment_notes")
        if isinstance(commitment_notes, str):
            commitment_notes = commitment_notes.strip()
        observation = payload.get("observation")
        if isinstance(observation, str):
            observation = observation.strip()
        commitment_date = payload.get("commitment_date")
        if isinstance(commitment_date, str):
            commitment_date = commitment_date.strip() or None
        owner_email = str(payload.get("control_owner_email") or payload.get("owner_email") or "").strip() or None
        framework = str(payload.get("framework") or "").strip() or None
        governance_mode = str(payload.get("governance_mode") or "").strip() or None
        evaluate_after = bool(payload.get("evaluate_after", True))
        sync_status = bool(payload.get("sync_status", True))

        if not updates and not commitment_state and not status_val and not owner_email and eta is None and observation is None and commitment_notes is None and not_applicable is None:
            return jsonify({"error": "Provide 'updates', 'commitment_state', 'status', 'not_applicable', 'owner_email', 'eta', or a comment ('observation'/'commitment_notes')."}), 400

        try:
            call_kwargs: dict[str, Any] = {
                "app_name": app_name,
                "updates": updates,
                "control_ids": control_ids,
                "commitment_state": commitment_state,
                "eta": eta,
                "commitment_notes": commitment_notes,
                "commitment_date": commitment_date,
                "owner_email": owner_email,
                "evaluate_after": evaluate_after,
                "sync_status": sync_status,
                "framework_ref_or_name": framework,
            }
            if status_val:
                call_kwargs["status"] = status_val
            if observation is not None:
                call_kwargs["observation"] = observation
            if governance_mode:
                call_kwargs["governance_mode"] = governance_mode
            if not_applicable is not None:
                call_kwargs["not_applicable"] = not_applicable
            res = manager.update_design_control_commitments(**call_kwargs)
            return jsonify(res)
        except ValueError as ve:
            return jsonify({"error": str(ve)}), 400
        except Exception as exc:
            return jsonify({"error": str(exc)}), 500

    @app.route("/api/evaluate-design", methods=["POST"])
    def api_evaluate_design():
        """Evaluate design-phase control decisions ('deprecated' controls -> Risk Scenarios)."""
        payload = request.get_json() or {}
        app_name = str(payload.get("app_name", "")).strip()
        framework = str(payload.get("framework") or "").strip() or None

        if not app_name:
            return jsonify({"error": "Missing 'app_name' parameter."}), 400

        def _job():
            print(f"---> Evaluating design-phase control decisions for '{app_name}'...")
            res = manager.evaluate_design_phase_controls(
                app_name=app_name,
                framework_ref_or_name=framework,
            )
            print(f"     [OK] Framework:                  {res.get('framework')}")
            print(f"     [OK] Impact Level:               {res.get('impact_level')}/4")
            print(f"     [OK] Accepted / Planned Controls: {res.get('accepted_count', 0)}")
            print(f"     [OK] Declined ('deprecated'):     {res.get('declined_count', 0)}")
            print(f"     [OK] Risk Scenarios Raised:       {len(res.get('risk_scenarios_created', []))}")
            for sc in res.get("risk_scenarios_created", []):
                print(f"          - {sc}")
            if res.get("risk_scenarios_removed"):
                print(f"     [OK] Stale Scenarios Pruned:      {len(res.get('risk_scenarios_removed', []))}")
            return res

        task_id = TASK_MANAGER.create_task(f"Evaluate Design Decisions for {app_name}", _job)
        return jsonify({"task_id": task_id, "message": "Design-phase decision evaluation started."})

    @app.route("/api/design-exceptions/<path:app_name>", methods=["GET"])
    def api_design_exceptions_get(app_name: str):
        """List all Security Exceptions associated with an application's design controls."""
        app_name_clean = str(app_name or "").strip()
        as_of_date = str(request.args.get("as_of_date") or "").strip() or None
        if not app_name_clean:
            return jsonify({"error": "Missing 'app_name' parameter."}), 400
        if as_of_date:
            from datetime import date as _date
            try:
                _date.fromisoformat(as_of_date[:10])
            except ValueError:
                return jsonify({"error": f"Invalid 'as_of_date' value '{as_of_date}'. Expected YYYY-MM-DD."}), 400
        try:
            res = manager.get_design_security_exceptions(app_name=app_name_clean, as_of_date=as_of_date)
            return jsonify(res)
        except ValueError as ve:
            msg = str(ve)
            status_code = 404 if "not found" in msg.lower() else 400
            return jsonify({"error": msg}), status_code
        except Exception as exc:
            return jsonify({"error": str(exc)}), 500

    @app.route("/api/design-exceptions", methods=["POST"])
    def api_design_exceptions_post():
        """Create or update/approve a time-bound Security Exception for phased Go-Live waivers."""
        payload = request.get_json() or {}
        app_name = str(payload.get("app_name", "")).strip()
        if not app_name:
            return jsonify({"error": "Missing 'app_name' parameter."}), 400
        framework = str(payload.get("framework") or "").strip() or None
        evaluate_after = bool(payload.get("evaluate_after", True))
        exception_id = str(payload.get("exception_id") or "").strip() or None

        try:
            if exception_id:
                res = manager.update_design_security_exception(
                    app_name=app_name,
                    exception_id=exception_id,
                    status=payload.get("status"),
                    expiration_date=payload.get("expiration_date"),
                    description=payload.get("description"),
                    observation=payload.get("observation"),
                    severity=payload.get("severity"),
                    evaluate_after=evaluate_after,
                    framework_ref_or_name=framework,
                )
            else:
                control_ids = payload.get("control_ids") or []
                if isinstance(control_ids, str):
                    control_ids = [c.strip() for c in control_ids.split(",") if c.strip()]
                raw_severity = payload.get("severity", 2)
                if raw_severity is None or isinstance(raw_severity, bool):
                    return jsonify({"error": "Invalid 'severity' parameter; expected an integer 0..4."}), 400
                try:
                    severity_val = int(raw_severity)
                except (ValueError, TypeError):
                    return jsonify({"error": "Invalid 'severity' parameter; expected an integer 0..4."}), 400
                res = manager.create_design_security_exception(
                    app_name=app_name,
                    name=str(payload.get("name") or "").strip(),
                    control_ids=list(control_ids),
                    expiration_date=str(payload.get("expiration_date") or "").strip(),
                    description=str(payload.get("description") or "").strip(),
                    status=str(payload.get("status") or "in_review").strip(),
                    severity=severity_val,
                    observation=str(payload.get("observation") or "").strip(),
                    owner_email=str(payload.get("owner_email") or "").strip() or None,
                    ref_id=str(payload.get("ref_id") or "").strip() or None,
                    link=str(payload.get("link") or "").strip() or None,
                    evaluate_after=evaluate_after,
                    framework_ref_or_name=framework,
                    auto_create_risk_acceptance=bool(payload.get("auto_create_risk_acceptance", False)),
                    risk_approver_email=str(payload.get("risk_approver_email") or "").strip() or None,
                    submit_risk_acceptance=bool(payload.get("submit_risk_acceptance", True)),
                )
            return jsonify(res)
        except ValueError as ve:
            msg = str(ve)
            status_code = 404 if "not found" in msg.lower() else 400
            return jsonify({"error": msg}), status_code
        except Exception as exc:
            return jsonify({"error": str(exc)}), 500

    @app.route("/api/risk-acceptances", methods=["GET"])
    def api_risk_acceptances_list():
        """List formal Risk Acceptances across the workspace or for a specific ?app_name=."""
        app_name_clean = str(request.args.get("app_name") or "").strip() or None
        as_of_date = str(request.args.get("as_of_date") or "").strip() or None
        if as_of_date:
            from datetime import date as _date
            try:
                _date.fromisoformat(as_of_date[:10])
            except ValueError:
                return jsonify({"error": f"Invalid 'as_of_date' value '{as_of_date}'. Expected YYYY-MM-DD."}), 400
        try:
            res = manager.get_risk_acceptances(app_name=app_name_clean, as_of_date=as_of_date)
            return jsonify(res)
        except ValueError as ve:
            msg = str(ve)
            status_code = 404 if "not found" in msg.lower() else 400
            return jsonify({"error": msg}), status_code
        except Exception as exc:
            return jsonify({"error": str(exc)}), 500

    @app.route("/api/risk-acceptances/<path:app_name>", methods=["GET"])
    def api_risk_acceptances_get(app_name: str):
        """List formal Risk Acceptances and Risk Scenarios for a specific application."""
        app_name_clean = str(app_name or "").strip()
        as_of_date = str(request.args.get("as_of_date") or "").strip() or None
        if not app_name_clean:
            return jsonify({"error": "Missing 'app_name' parameter."}), 400
        if as_of_date:
            from datetime import date as _date
            try:
                _date.fromisoformat(as_of_date[:10])
            except ValueError:
                return jsonify({"error": f"Invalid 'as_of_date' value '{as_of_date}'. Expected YYYY-MM-DD."}), 400
        try:
            res = manager.get_risk_acceptances(app_name=app_name_clean, as_of_date=as_of_date)
            return jsonify(res)
        except ValueError as ve:
            msg = str(ve)
            status_code = 404 if "not found" in msg.lower() else 400
            return jsonify({"error": msg}), status_code
        except Exception as exc:
            return jsonify({"error": str(exc)}), 500

    @app.route("/api/risk-approvers", methods=["GET", "POST"])
    def api_risk_approvers():
        """List domain Risk Acceptance approvers (GET) or grant CISO / Approver permissions (POST)."""
        if request.method == "GET":
            domain_name = str(request.args.get("domain") or "").strip() or None
            app_name = str(request.args.get("app_name") or "").strip() or None
            try:
                res = manager.get_domain_approvers(domain_name=domain_name, app_name=app_name)
                return jsonify(res)
            except ValueError as ve:
                return jsonify({"error": str(ve)}), 400
            except Exception as exc:
                return jsonify({"error": str(exc)}), 500

        payload = request.get_json() or {}
        user_email = str(
            payload.get("email")
            or payload.get("user_email")
            or payload.get("approver_email")
            or ""
        ).strip()
        if not user_email or "@" not in user_email:
            return jsonify({"error": "A valid 'email' address is required."}), 400
        domain_name = str(payload.get("domain") or payload.get("domain_name") or "").strip() or None
        app_name = str(payload.get("app_name") or "").strip() or None
        role_profile = str(payload.get("role_profile") or payload.get("role") or "ciso").strip().lower()
        first_name = str(payload.get("first_name") or "").strip()
        last_name = str(payload.get("last_name") or "").strip()
        try:
            res = manager.provision_risk_approver(
                user_email=user_email,
                domain_name=domain_name,
                app_name=app_name,
                role_profile=role_profile,
                first_name=first_name,
                last_name=last_name,
            )
            return jsonify(res)
        except ValueError as ve:
            return jsonify({"error": str(ve)}), 400
        except Exception as exc:
            return jsonify({"error": str(exc)}), 500

    @app.route("/api/risk-acceptances", methods=["POST"])
    def api_risk_acceptances_post():
        """Create or update a formal Risk Acceptance for an application's Risk Scenarios."""
        payload = request.get_json() or {}
        acceptance_id = str(payload.get("acceptance_id") or "").strip() or None
        app_name = str(payload.get("app_name") or "").strip()

        try:
            grant_approver_role = payload.get("grant_approver_role", True)
            if isinstance(grant_approver_role, str):
                grant_approver_role = grant_approver_role.strip().lower() not in {"false", "0", "no"}
            else:
                grant_approver_role = bool(grant_approver_role)
            approver_role_profile = str(payload.get("approver_role_profile") or "approver").strip().lower()

            if acceptance_id:
                scenario_ids = payload.get("scenario_ids")
                if isinstance(scenario_ids, str):
                    scenario_ids = [s.strip() for s in scenario_ids.split(",") if s.strip()]
                res = manager.update_risk_acceptance(
                    acceptance_id=acceptance_id,
                    app_name=app_name or None,
                    name=payload.get("name"),
                    scenario_ids=scenario_ids,
                    approver_email=payload.get("approver_email"),
                    expiry_date=payload.get("expiry_date"),
                    justification=payload.get("justification"),
                    description=payload.get("description"),
                    submit=payload.get("submit"),
                    grant_approver_role=grant_approver_role,
                    approver_role_profile=approver_role_profile,
                )
            else:
                if not app_name:
                    return jsonify({"error": "Missing 'app_name' parameter."}), 400
                scenario_ids = payload.get("scenario_ids")
                if isinstance(scenario_ids, str):
                    scenario_ids = [s.strip() for s in scenario_ids.split(",") if s.strip()]
                res = manager.create_risk_acceptance(
                    app_name=app_name,
                    name=str(payload.get("name") or "").strip(),
                    scenario_ids=list(scenario_ids) if scenario_ids else None,
                    approver_email=str(payload.get("approver_email") or "").strip() or None,
                    expiry_date=str(payload.get("expiry_date") or "").strip() or None,
                    justification=str(payload.get("justification") or "").strip(),
                    description=str(payload.get("description") or "").strip(),
                    submit=bool(payload.get("submit", False)),
                    auto_accept=bool(payload.get("auto_accept", False)),
                    grant_approver_role=grant_approver_role,
                    approver_role_profile=approver_role_profile,
                )
            return jsonify(res)
        except ValueError as ve:
            msg = str(ve)
            status_code = 404 if "not found" in msg.lower() else 400
            return jsonify({"error": msg}), status_code
        except Exception as exc:
            return jsonify({"error": str(exc)}), 500

    @app.route("/api/risk-acceptances/<acceptance_id>/<action>", methods=["POST"])
    def api_risk_acceptances_transition(acceptance_id: str, action: str):
        """Transition a Risk Acceptance (submit, accept, reject, revoke, draft)."""
        payload = request.get_json(silent=True) or {}
        app_name = str(payload.get("app_name") or "").strip() or None
        try:
            res = manager.transition_risk_acceptance(
                acceptance_id=acceptance_id,
                action=action,
                app_name=app_name,
            )
            return jsonify(res)
        except ValueError as ve:
            msg = str(ve)
            status_code = 404 if "not found" in msg.lower() else 400
            return jsonify({"error": msg}), status_code
        except Exception as exc:
            return jsonify({"error": str(exc)}), 500

    @app.route("/api/risk-acceptances/<acceptance_id>", methods=["DELETE"])
    def api_risk_acceptances_delete(acceptance_id: str):
        """Delete a Risk Acceptance by UUID."""
        app_name = str(request.args.get("app_name") or "").strip() or None
        try:
            res = manager.delete_risk_acceptance(acceptance_id=acceptance_id, app_name=app_name)
            return jsonify(res)
        except ValueError as ve:
            msg = str(ve)
            status_code = 404 if "not found" in msg.lower() else 400
            return jsonify({"error": msg}), status_code
        except Exception as exc:
            return jsonify({"error": str(exc)}), 500

    @app.route("/api/go-live-readiness/<path:app_name>", methods=["GET"])
    def api_go_live_readiness_get(app_name: str):
        """Synchronous read-only tiered Go-Live readiness check for live UI inspection."""
        app_name_clean = str(app_name or "").strip()
        framework = str(request.args.get("framework") or "").strip() or None
        as_of_date = str(request.args.get("as_of_date") or "").strip() or None
        strict_arg = request.args.get("strict")
        max_days_arg = request.args.get("conditional_max_eta_days")
        governance_mode = str(request.args.get("governance_mode") or "").strip() or None
        if not app_name_clean:
            return jsonify({"error": "Missing 'app_name' parameter."}), 400
        if as_of_date:
            from datetime import date as _date
            try:
                _date.fromisoformat(as_of_date[:10])
            except ValueError:
                return jsonify({"error": f"Invalid 'as_of_date' value '{as_of_date}'. Expected YYYY-MM-DD."}), 400
        parsed_max_days: int | None = None
        if max_days_arg is not None and str(max_days_arg).strip():
            try:
                parsed_max_days = int(max_days_arg)
            except (TypeError, ValueError):
                return jsonify({"error": f"Invalid 'conditional_max_eta_days' value '{max_days_arg}'. Expected integer."}), 400
        try:
            call_kwargs: dict[str, Any] = {
                "app_name": app_name_clean,
                "framework_ref_or_name": framework,
                "as_of_date": as_of_date,
            }
            if strict_arg is not None:
                call_kwargs["strict"] = str(strict_arg).strip().lower() in ("1", "true", "yes")
            if parsed_max_days is not None:
                call_kwargs["conditional_max_eta_days"] = parsed_max_days
            if governance_mode:
                call_kwargs["governance_mode"] = governance_mode
            res = manager.check_go_live_readiness(**call_kwargs)
            return jsonify(res)
        except ValueError as ve:
            msg = str(ve)
            status_code = 404 if "not found" in msg.lower() else 400
            return jsonify({"error": msg}), status_code
        except Exception as exc:
            return jsonify({"error": str(exc)}), 500

    @app.route("/api/go-live-readiness", methods=["POST"])
    def api_go_live_readiness():
        """Run tiered Go-Live readiness gate check for a design-phase application (read-only)."""
        payload = request.get_json() or {}
        app_name = str(payload.get("app_name", "")).strip()
        framework = str(payload.get("framework") or "").strip() or None
        as_of_date = str(payload.get("as_of_date") or "").strip() or None
        has_strict = "strict" in payload
        strict_val = bool(payload.get("strict", False))
        has_max_days = payload.get("conditional_max_eta_days") is not None
        max_days_val: int | None = None
        if has_max_days:
            try:
                max_days_val = int(payload["conditional_max_eta_days"])
            except (TypeError, ValueError):
                return jsonify({"error": f"Invalid 'conditional_max_eta_days' value '{payload['conditional_max_eta_days']}'. Expected integer."}), 400
        governance_mode = str(payload.get("governance_mode") or "").strip() or None

        if not app_name:
            return jsonify({"error": "Missing 'app_name' parameter."}), 400
        if as_of_date:
            from datetime import date as _date
            try:
                _date.fromisoformat(as_of_date[:10])
            except ValueError:
                return jsonify({"error": f"Invalid 'as_of_date' value '{as_of_date}'. Expected YYYY-MM-DD."}), 400

        def _job():
            print(f"---> Checking Go-Live readiness gate for '{app_name}'...")
            call_kwargs: dict[str, Any] = {
                "app_name": app_name,
                "framework_ref_or_name": framework,
                "as_of_date": as_of_date,
            }
            if has_strict:
                call_kwargs["strict"] = strict_val
            if has_max_days and max_days_val is not None:
                call_kwargs["conditional_max_eta_days"] = max_days_val
            if governance_mode:
                call_kwargs["governance_mode"] = governance_mode
            res = manager.check_go_live_readiness(**call_kwargs)
            if not res.get("ready"):
                gate_label = "BLOCKED"
            elif res.get("conditional_go_live"):
                cond_tags = []
                if res.get("conditional_open_count"):
                    cond_tags.append(f"{res['conditional_open_count']} P3/P4 deferred")
                if res.get("exception_waived_count"):
                    cond_tags.append(f"{res['exception_waived_count']} Exception-waived")
                gate_label = f"CONDITIONAL GO-LIVE ({', '.join(cond_tags) or 'Deferred'})"
            else:
                gate_label = "READY FOR GO-LIVE"
            print(f"     Gate Status:        {gate_label}")
            print(f"     Lifecycle Stage:    {res.get('lifecycle_stage')}")
            if res.get("asset_lifecycle_stage"):
                print(f"     Asset Lifecycle:    {res.get('asset_lifecycle_stage')}")
            print(
                f"     Control Completion: {res.get('completion_pct')}% "
                f"({res.get('active_count', 0)} active / {res.get('open_count', 0)} open / {res.get('declined_count', 0)} declined)"
            )
            if res.get("commitment_gate_status"):
                cc = res.get("commitment_counts") or {}
                print(
                    f"     Commitment Gate:    {str(res.get('commitment_gate_status')).upper()} "
                    f"({res.get('commitment_pct', 0)}% triaged | in_negotiation={cc.get('in_negotiation', 0)}, "
                    f"committed={cc.get('committed', 0)}, fulfilled={cc.get('fulfilled', 0)}, declined={cc.get('declined', 0)})"
                )
            if res.get("eta_slipped_count"):
                print(f"     ETA Slippage Drift: {res.get('eta_slipped_count')} control(s) past committed_eta")
            if res.get("conditional_open_count"):
                print(f"     Conditional P3/P4:  {res.get('conditional_open_count')} deferred (blocking open: {res.get('blocking_open_count', 0)})")
            if res.get("exception_waived_count"):
                print(f"     Exception Waived:   {res.get('exception_waived_count')} control(s) covered by approved Security Exception(s)")
            if res.get("overdue_count"):
                print(f"     Overdue Controls:   {res.get('overdue_count')}")
            if res.get("blockers"):
                print("     [BLOCKERS]")
                for b in res["blockers"]:
                    print(f"       - {b}")
            if res.get("warnings"):
                print("     [WARNINGS]")
                for w in res["warnings"]:
                    print(f"       - {w}")
            return res

        task_id = TASK_MANAGER.create_task(f"Check Go-Live Readiness for {app_name}", _job)
        return jsonify({"task_id": task_id, "message": "Go-Live readiness check started."})

    @app.route("/api/promote-to-production", methods=["POST"])
    def api_promote_to_production():
        """Run tiered Go-Live gate and promote a 'To be built' application to 'Existing app'."""
        payload = request.get_json() or {}
        app_name = str(payload.get("app_name", "")).strip()
        framework = str(payload.get("framework") or "").strip() or None
        force = bool(payload.get("force", False))
        dry_run = bool(payload.get("dry_run", False))
        activate_tracks = bool(payload.get("activate_tracks", False))
        as_of_date = str(payload.get("as_of_date") or "").strip() or None
        has_strict = "strict" in payload
        strict_val = bool(payload.get("strict", False))
        has_max_days = payload.get("conditional_max_eta_days") is not None
        max_days_val: int | None = None
        if has_max_days:
            try:
                max_days_val = int(payload["conditional_max_eta_days"])
            except (TypeError, ValueError):
                return jsonify({"error": f"Invalid 'conditional_max_eta_days' value '{payload['conditional_max_eta_days']}'. Expected integer."}), 400
        governance_mode = str(payload.get("governance_mode") or "").strip() or None

        if not app_name:
            return jsonify({"error": "Missing 'app_name' parameter."}), 400
        if as_of_date:
            from datetime import date as _date
            try:
                _date.fromisoformat(as_of_date[:10])
            except ValueError:
                return jsonify({"error": f"Invalid 'as_of_date' value '{as_of_date}'. Expected YYYY-MM-DD."}), 400

        def _job():
            mode_str = " [DRY RUN]" if dry_run else (" [FORCE]" if force else (" [STRICT]" if (has_strict and strict_val) else ""))
            print(f"---> Promoting '{app_name}' to Production ('Existing app'){mode_str}...")
            call_kwargs: dict[str, Any] = {
                "app_name": app_name,
                "framework_ref_or_name": framework,
                "force": force,
                "dry_run": dry_run,
                "activate_tracks": activate_tracks,
                "as_of_date": as_of_date,
            }
            if has_strict:
                call_kwargs["strict"] = strict_val
            if has_max_days and max_days_val is not None:
                call_kwargs["conditional_max_eta_days"] = max_days_val
            if governance_mode:
                call_kwargs["governance_mode"] = governance_mode
            res = manager.promote_to_production(**call_kwargs)
            if res.get("blocked"):
                print(f"     [BLOCKED] {res.get('message')}")
                for b in (res.get("readiness") or {}).get("blockers", []):
                    print(f"       - {b}")
                return res

            tag = "[DRY RUN]" if dry_run else "[OK]"
            print(f"     {tag} {res.get('message')}")
            if res.get("conditional_go_live"):
                print("     [CONDITIONAL] Deferred / Security-Exception-waived controls remain actively tracked for post-launch remediation.")
            print(f"     {tag} Selected IGs: {', '.join(res.get('selected_implementation_groups') or [])}")
            print(f"     {tag} Controls Preserved: {res.get('preserved_controls_count', 0)}")
            for act in res.get("actions") or []:
                print(f"          - {act}")
            return res

        task_id = TASK_MANAGER.create_task(f"Promote {app_name} to Production", _job)
        return jsonify({"task_id": task_id, "message": "Promote to production task started."})

    # -----------------------------------------------------------------------
    # Controls Linking Endpoint (Feature 6)
    # -----------------------------------------------------------------------

    @app.route("/api/link-controls", methods=["POST"])
    def api_link_controls():
        """Link active and planned controls to risk scenarios."""
        payload = request.get_json() or {}
        target = (payload.get("target") or "all").strip()

        def _job():
            if target == "all":
                print("Linking controls across all example applications...")
                res = manager.link_all_controls_to_risk_scenarios()
                for r in res:
                    print(f"  * {r.get('app_name')}: {r.get('scenarios_updated', 0)} scenarios updated | {r.get('existing_controls', 0)} active, {r.get('planned_controls', 0)} planned")
                return {"summary": res}
            else:
                print(f"Linking controls for '{target}'...")
                res = manager.link_controls_for_application(target)
                print(f"  * Updated {res.get('scenarios_updated', 0)} scenarios | {res.get('existing_controls', 0)} active, {res.get('planned_controls', 0)} planned")
                return res

        task_id = TASK_MANAGER.create_task(f"Link Controls ({target})", _job)
        return jsonify({"task_id": task_id, "message": "Control linking started."})

    # -----------------------------------------------------------------------
    # Removal & Teardown Endpoints (Features 6 & 7)
    # -----------------------------------------------------------------------

    @app.route("/api/remove", methods=["POST"])
    def api_remove():
        """Remove example applications from CISO Assistant."""
        payload = request.get_json() or {}
        target = (payload.get("target") or "all").strip()

        def _job():
            if target == "all":
                status_list = manager.get_status()
                created = [s for s in status_list if s.get("exists")]
                print(f"Removing {len(created)} example applications from CISO Assistant...")
                results = []
                for s in created:
                    app_name = s["name"]
                    print(f"---> Deleting {app_name}...")
                    del_res = manager.remove_example_application(s["id"])
                    results.append({"name": app_name, "details": del_res})
                print("\n[SUCCESS] Completed removal of all example applications.")
                return {"deleted_apps": results, "count": len(results)}
            else:
                print(f"---> Removing {target} from CISO Assistant...")
                del_res = manager.remove_example_application(target)
                print(f"[SUCCESS] Successfully removed {target}.")
                return {"target": target, "details": del_res}

        task_id = TASK_MANAGER.create_task(f"Remove Application(s) ({target})", _job)
        return jsonify({"task_id": task_id, "message": "Removal started."})

    # -----------------------------------------------------------------------
    # Offline Risk Simulation Studio (Feature 8)
    # -----------------------------------------------------------------------

    @app.route("/api/offline-simulation")
    def api_offline_simulation():
        """Run local risk scenario evaluation and matrix calculations without live API calls."""
        app_filter = request.args.get("app_id")
        simulators: dict[str, ApplicationRiskSimulator] = {}
        risk_labels = {0: "1 - Very Low", 1: "2 - Low", 2: "3 - Medium", 3: "4 - High", 4: "5 - Very High"}
        priority_labels = {1: "1 (Urgent)", 2: "2 (High)", 3: "3 (Medium)", 4: "4 (Low)"}

        # Initialize 4x4 matrix stats counts
        matrix_grid = {f"{lh}_{imp}": 0 for lh in range(1, 5) for imp in range(1, 5)}

        evaluations = []
        apps = manager.get_example_applications()
        if app_filter:
            apps = [a for a in apps if a.get("id") == app_filter or a.get("name") == app_filter]

        for app_entry in apps:
            answers_path = app_entry.get("yaml_path")
            if not answers_path or not Path(answers_path).exists():
                continue

            fw_yaml = app_entry.get("framework_yaml", "YML/newDPP.yml")
            if fw_yaml not in simulators:
                simulators[fw_yaml] = ApplicationRiskSimulator(fw_yaml)
            sim = simulators[fw_yaml]

            results = sim.evaluate_application(answers_path)
            conf_impact = results.get("confidentiality_impact", results.get("impact_level", 1))
            avail_impact = results.get("availability_impact", conf_impact)

            # Filter scores to requirement nodes
            scores = {
                req: score for req, score in sorted(results["requirement_scores"].items())
                if req in sim.req_nodes
            }

            scenarios_list = []
            for sc_name, sc_data in results["scenarios"].items():
                lh = sc_data["scaled_likelihood"]
                imp = sc_data["scaled_impact"]
                key = f"{lh}_{imp}"
                if key in matrix_grid:
                    matrix_grid[key] += 1

                m_id = sc_data["matrix_risk_id"]
                p_id = sc_data["control_priority"]
                scenarios_list.append({
                    "name": sc_name,
                    "likelihood": lh,
                    "impact": imp,
                    "matrix_risk_id": m_id,
                    "matrix_risk_label": risk_labels.get(m_id, str(m_id)),
                    "control_priority": p_id,
                    "priority_label": priority_labels.get(p_id, str(p_id)),
                })

            evaluations.append({
                "id": app_entry.get("id"),
                "name": app_entry.get("name"),
                "label": app_entry.get("label"),
                "description": app_entry.get("description"),
                "framework_name": app_entry.get("framework_name", "Multi-level DPP"),
                "framework_ref": app_entry.get("framework_ref", "mls"),
                "confidentiality_impact": conf_impact,
                "availability_impact": avail_impact,
                "requirement_scores": scores,
                "scenarios": scenarios_list,
            })

        return jsonify({
            "applications": evaluations,
            "matrix_counts": matrix_grid,
        })

    # -----------------------------------------------------------------------
    # Disaster Recovery & Backup Endpoints (Feature 9)
    # -----------------------------------------------------------------------

    @app.route("/api/backups")
    def api_backups():
        """List all discovered backups with metadata and hashes."""
        backups = manager.list_backups()
        return jsonify(backups)

    @app.route("/api/backups/create", methods=["POST"])
    def api_backup_create():
        """Create a new backup (workspace snapshot, framework snapshot, or database dump)."""
        payload = request.get_json(silent=True)
        if payload is None:
            payload = {}
        if not isinstance(payload, dict):
            return jsonify({"error": "Invalid JSON body: expected an object."}), 400
        raw_type = payload.get("type", "snapshot")
        if not isinstance(raw_type, str) or not raw_type.strip():
            return jsonify({"error": "Invalid 'type' parameter; expected a non-empty string."}), 400
        b_type = raw_type.strip().lower()
        notes = payload.get("notes")
        fw_id = payload.get("framework_id") or payload.get("framework")

        def _job():
            if b_type == "dump":
                print("Initiating full server-side database dump via /api/serdes/dump-db/...")
                dump_path = manager.create_database_dump()
                if not dump_path:
                    raise RuntimeError("Failed to create database dump.")
                stat = manager.inspect_backup(dump_path)
                print(f"[SUCCESS] Database dump created: {stat['filename']} ({stat['size_formatted']})")
                print(f"SHA-256: {stat['sha256']}")
                return stat
            elif b_type in ("framework", "framework_snapshot"):
                print("Exporting framework version & questionnaire answers snapshot...")
                snap_path = manager.create_framework_snapshot(framework_id_or_ref=fw_id, notes=notes)
                stat = manager.inspect_backup(snap_path)
                print(f"[SUCCESS] Framework snapshot created: {stat['filename']} ({stat['size_formatted']})")
                print(f"SHA-256: {stat['sha256']}")
                return stat
            else:
                print("Exporting workspace resources to portable JSON snapshot...")
                snapshot_path = manager.create_workspace_snapshot()
                stat = manager.inspect_backup(snapshot_path)
                print(f"[SUCCESS] Workspace snapshot created: {stat['filename']} ({stat['size_formatted']})")
                print(f"SHA-256: {stat['sha256']}")
                return stat

        task_id = TASK_MANAGER.create_task(f"Create {b_type.capitalize()} Backup", _job)
        return jsonify({"task_id": task_id, "message": f"Backup creation ({b_type}) started."})

    def _resolve_backup_path(filename: str) -> tuple[Path | None, str]:
        safe_name = secure_filename((filename or "").strip())
        if not safe_name:
            return None, ""
        b_dir = manager.backup_manager.get_backup_dir()
        for candidate in (b_dir / safe_name, b_dir / "framework_snapshots" / safe_name):
            if candidate.exists() and not candidate.is_dir():
                return candidate, safe_name
        return None, safe_name

    @app.route("/api/backups/inspect/<filename>")
    def api_backup_inspect(filename: str):
        """Inspect a specific backup file (supports top-level backups and framework_snapshots/)."""
        target, safe_name = _resolve_backup_path(filename)
        if not safe_name:
            return jsonify({"error": "Invalid backup filename."}), 400
        if not target:
            abort(404, description=f"Backup file '{safe_name}' not found.")
        stat = manager.inspect_backup(target)
        return jsonify(stat)

    @app.route("/api/backups/download/<filename>")
    def api_backup_download(filename: str):
        """Download a backup file (supports top-level backups and framework_snapshots/)."""
        target, safe_name = _resolve_backup_path(filename)
        if not safe_name:
            return jsonify({"error": "Invalid backup filename."}), 400
        if not target:
            abort(404, description=f"Backup file '{safe_name}' not found.")
        return send_from_directory(str(target.parent.resolve()), target.name, as_attachment=True)

    @app.route("/api/backups/upload", methods=["POST"])
    def api_backup_upload():
        """Upload a backup file (.json, .dump, .sql) to the backups directory."""
        if "file" not in request.files:
            return jsonify({"error": "No file part in the request."}), 400

        file = request.files["file"]
        if not file or not file.filename:
            return jsonify({"error": "No file selected."}), 400

        safe_name = secure_filename(file.filename)
        if not any(safe_name.endswith(ext) for ext in (".json", ".dump", ".sql")):
            return jsonify({"error": "Invalid backup file extension. Must be .json, .dump, or .sql."}), 400

        b_dir = manager.backup_manager.get_backup_dir()
        target_path = b_dir / safe_name
        file.save(target_path)

        stat = manager.inspect_backup(target_path)
        return jsonify({
            "message": f"Successfully uploaded '{safe_name}'.",
            "stat": stat,
        })

    @app.route("/api/backups/restore", methods=["POST"])
    def api_backup_restore():
        """Restore workspace state from a backup file."""
        payload = request.get_json() or {}
        filename = (payload.get("filename") or "").strip()
        target, safe_name = _resolve_backup_path(filename)
        if not safe_name:
            return jsonify({"error": "Invalid backup filename."}), 400
        if not target:
            return jsonify({"error": f"Backup file '{safe_name}' not found."}), 404

        stat = manager.inspect_backup(target)
        b_type = stat.get("type", "unknown")

        def _job():
            print(f"---> Restoring from {safe_name} (Type: {b_type}, Size: {stat['size_formatted']})...")
            print(f"     SHA-256: {stat['sha256']}")
            if b_type == "database_dump" or target.suffix in (".dump", ".sql"):
                res = manager.restore_database_dump(target)
                if res is True or (isinstance(res, dict) and not res.get("error")):
                    print("[SUCCESS] Database restore completed successfully!")
                    return {"status": "success", "type": "dump"}
                else:
                    raise RuntimeError(f"Database restore failed: {res}")
            elif b_type == "workspace_snapshot":
                res = manager.restore_workspace_snapshot(target)
                if res.get("status") == "success":
                    print("[SUCCESS] Workspace snapshot restored successfully!")
                    return res
                else:
                    raise RuntimeError(f"Snapshot restore failed: {res.get('details')}")
            elif b_type in ("framework_snapshot", "framework_answers_snapshot"):
                dry_run = payload.get("dry_run", False)
                ca_id = payload.get("compliance_assessment_id")
                res = manager.restore_framework_snapshot(target, compliance_assessment_id=ca_id, dry_run=dry_run)
                if res.get("status") == "success":
                    print(f"[SUCCESS] Framework snapshot restored successfully! ({res.get('total_requirements_updated')} updated)")
                    return res
                else:
                    raise RuntimeError(f"Framework snapshot restore failed: {res.get('details')}")
            else:
                raise ValueError(f"Unrecognized backup format: {safe_name}")

        task_id = TASK_MANAGER.create_task(f"Restore Backup ({safe_name})", _job)
        return jsonify({"task_id": task_id, "message": "Restore operation started."})

    @app.route("/api/backups/<filename>", methods=["DELETE"])
    def api_backup_delete(filename: str):
        """Safely delete a backup file."""
        target, safe_name = _resolve_backup_path(filename)
        if not safe_name:
            return jsonify({"error": "Invalid backup filename."}), 400
        if not target:
            abort(404, description=f"Backup file '{safe_name}' not found.")
        try:
            target.unlink()
            return jsonify({"message": f"Backup '{safe_name}' deleted successfully."})
        except Exception as e:
            return jsonify({"error": f"Failed to delete backup: {e}"}), 500

    @app.route("/api/framework-snapshots")
    def api_framework_snapshots_list():
        """List all framework version & questionnaire answer snapshots."""
        backups = manager.list_backups()
        fw_snaps = [b for b in backups if b.get("type") == "framework_snapshot"]
        return jsonify(fw_snaps)

    @app.route("/api/framework-snapshots/create", methods=["POST"])
    def api_framework_snapshot_create():
        """Create a framework version & questionnaire answers snapshot."""
        payload = request.get_json() or {}
        fw_id = payload.get("framework_id") or payload.get("framework")
        notes = payload.get("notes")

        def _job():
            print("Creating framework & questionnaire answers snapshot...")
            snap_path = manager.create_framework_snapshot(framework_id_or_ref=fw_id, notes=notes)
            stat = manager.inspect_backup(snap_path)
            print(f"[SUCCESS] Framework snapshot created: {stat['filename']} ({stat['size_formatted']})")
            return stat

        task_id = TASK_MANAGER.create_task("Create Framework Snapshot", _job)
        return jsonify({"task_id": task_id, "message": "Framework snapshot creation started."})

    @app.route("/api/framework-snapshots/restore", methods=["POST"])
    def api_framework_snapshot_restore():
        """Restore or migrate questionnaire answers from a framework snapshot."""
        payload = request.get_json() or {}
        filename = (payload.get("filename") or "").strip()
        dry_run = payload.get("dry_run", False)
        ca_id = payload.get("compliance_assessment_id")
        remap_rules = payload.get("remap_rules")

        target, safe_name = _resolve_backup_path(filename)
        if not safe_name:
            return jsonify({"error": "Invalid framework snapshot filename."}), 400
        if not target:
            return jsonify({"error": f"Framework snapshot file '{safe_name}' not found."}), 404

        def _job():
            print(f"Restoring framework answers from {safe_name} (Dry Run: {dry_run})...")
            res = manager.restore_framework_snapshot(
                target,
                compliance_assessment_id=ca_id,
                dry_run=dry_run,
                remap_rules=remap_rules,
            )
            if res.get("status") == "success":
                print(f"[SUCCESS] Framework snapshot restored! ({res.get('total_requirements_updated')} requirements updated)")
                return res
            else:
                raise RuntimeError(f"Framework restore failed: {res.get('details')}")

        task_id = TASK_MANAGER.create_task(f"Restore Framework Snapshot ({safe_name})", _job)
        return jsonify({"task_id": task_id, "message": "Framework restore operation started."})

    @app.route("/api/framework-snapshots/diff", methods=["POST"])
    def api_framework_snapshot_diff():
        """Diff two framework snapshots or compare snapshot against live state."""
        payload = request.get_json() or {}
        snap_a = (payload.get("snapshot_a") or "").strip()
        snap_b = (payload.get("snapshot_b") or "live").strip()

        path_a, safe_a = _resolve_backup_path(snap_a)
        if not safe_a:
            return jsonify({"error": "Invalid snapshot_a filename."}), 400
        if not path_a:
            return jsonify({"error": f"Snapshot A '{snap_a}' not found."}), 404

        path_b = None
        if snap_b and snap_b.lower() != "live":
            path_b, safe_b = _resolve_backup_path(snap_b)
            if not safe_b:
                return jsonify({"error": "Invalid snapshot_b filename."}), 400
            if not path_b:
                return jsonify({"error": f"Snapshot B '{snap_b}' not found."}), 404

        diff = manager.diff_framework_snapshots(path_a, path_b)
        return jsonify(diff)

    # -----------------------------------------------------------------------
    # Legacy Pipeline & Model Importer Endpoints
    # -----------------------------------------------------------------------

    @app.route("/api/pipeline", methods=["POST"])
    def api_run_pipeline():
        """Run the full legacy orchestration pipeline."""
        def _job():
            print("Running full legacy CISO Assistant orchestration pipeline...")
            data = utils.initialize_data_objects()
            initial_counts = utils.capture_counts(data)

            data["asset_dict"].create_missing_assets(data["perimeter_dict"])
            data["asset_dict"].reload()

            data["compliance_assessment_dict"].create_missing_compliance_assessments(
                data["framework_dict"],
                data["perimeter_dict"],
                data["asset_dict"],
            )

            data["compliance_assessment_dict"].assign_requirements_to_perimeter_owner(
                data["perimeter_dict"],
                data["compliance_assessment_dict"],
                data["requirement_assessment_dict"],
                data["requirement_assignment_dict"],
            )

            data["entity_assessment_dict"].create_external_entity_audits(
                data["entity_dict"],
                data["framework_dict"],
            )

            data["compliance_assessment_dict"].provision_design_phase_controls_for_pre_production(
                data["perimeter_dict"],
                data["requirement_assessment_dict"],
                asset_dict=data["asset_dict"],
            )
            data["applied_control_dict"].reload()

            data["compliance_assessment_dict"].create_risk_assessments(
                data["risk_assessment_dict"],
                data["risk_scenario_dict"],
                data["applied_control_dict"],
                data["asset_dict"],
                data["library_file"],
                data["requirement_assessment_dict"],
                data["risk_matrix_dict"],
                data["framework_dict"],
            )

            data["compliance_assessment_dict"].create_missing_applied_controls(
                data["applied_control_dict"],
                data["perimeter_dict"],
                data["reference_control_dict"],
            )

            data["compliance_assessment_dict"].update_asset_criticality(
                criticality_mapping,
                data["asset_dict"],
            )

            data["compliance_assessment_dict"].create_findings_assessments(
                data["findings_assessment_dict"],
                data["finding_dict"],
                requirement_assessment_dict=data["requirement_assessment_dict"],
                asset_dict=data["asset_dict"],
                vulnerability_dict=data.get("vulnerability_dict"),
                threat_dict=data.get("threat_dict"),
                framework_file=data.get("library_file"),
            )

            final_counts = utils.capture_counts(data)
            utils.print_run_summary(initial_counts, final_counts)
            return {
                "initial_counts": initial_counts,
                "final_counts": final_counts,
            }

        task_id = TASK_MANAGER.create_task("Run Full Orchestration Pipeline", _job)
        return jsonify({"task_id": task_id, "message": "Pipeline execution started."})

    @app.route("/api/model-import", methods=["POST"])
    def api_model_import():
        """Import department/entity YAML model into domains and external entities."""
        payload = request.get_json(silent=True)
        if payload is None:
            payload = {}
        if not isinstance(payload, dict):
            return jsonify({"error": "Invalid JSON body: expected an object."}), 400
        yaml_path = payload.get("yaml_path", "YML/sample_entity_assessment_model.yml")
        create_assessments = bool(payload.get("create_assessments", False))

        resolved_model_path, path_err = _resolve_workspace_yaml_path(yaml_path)
        if path_err:
            return jsonify({"error": path_err}), 400
        if not resolved_model_path or not resolved_model_path.exists():
            return jsonify({"error": f"YAML model file '{yaml_path}' not found."}), 404

        def _job():
            print(f"---> Importing department & TPRM model from {resolved_model_path}...")
            summary = import_department_external_entity_model(
                yaml_path=str(resolved_model_path),
                create_entity_assessments=create_assessments,
            )
            print(f"     Domains processed: {summary['domains_processed']}")
            print(f"     Entities processed: {summary['entities_processed']}")
            print(f"     Representative links: {summary['representative_links_created']}")
            print(f"     Assessments created: {summary['entity_assessments_created']}")
            if summary.get("issues"):
                print(f"     [WARNING] Issues encountered: {len(summary['issues'])}")
            return summary

        task_id = TASK_MANAGER.create_task(f"Import TPRM Model ({resolved_model_path.name})", _job)
        return jsonify({"task_id": task_id, "message": "Model import started."})

    return app


if __name__ == "__main__":
    flask_app = create_app()
    flask_app.run(host="0.0.0.0", port=5000, debug=False)

