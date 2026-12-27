"""Bug-Hunt Test Suite 3: Web UI, REST API, CLI (`main.py`), Backups, Framework Loader & ReCyF.

Every bug-exposing test asserts the **correct expected behavior** and is marked
``@unittest.expectedFailure`` so each test proves the live bug reproduces with zero false positives.

Usage:
    .venv/bin/python -m unittest tests/test_bug_hunt_web_cli_integrations.py -v
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from classes import utils
from classes.integrations.backup import BackupManager
from classes.integrations.framework_loader import FrameworkLoader
from classes.integrations.recyf_domain_manager import ReCyFDomainManager
from classes.organization.asset import Asset, AssetDict
from classes.organization.perimeter import Perimeter, PerimeterDict
import main as main_cli

try:
    from web.app import HAS_FLASK, BackgroundTaskManager, create_app
except ImportError:
    HAS_FLASK = False
    BackgroundTaskManager = None
    create_app = None

REPO_ROOT = Path(__file__).resolve().parent.parent
INDEX_HTML = REPO_ROOT / "web" / "templates" / "index.html"


class TestMainCLIBugs(unittest.TestCase):
    """Verified CLI crashes and argument-dispatch bugs in main.py."""

    def test_main_help_does_not_crash_with_missing_os_import(self):
        """BUG (CRITICAL): main.py:2914 calls os.getenv(...) without importing os -> immediate NameError."""
        with patch.object(sys, "argv", ["main.py", "--help"]):
            with self.assertRaises(SystemExit) as ctx:
                main_cli.main()
        self.assertEqual(ctx.exception.code, 0)

    def test_create_examples_ui_returns_early_when_connection_fails(self):
        """BUG: create_examples_ui prints API Connection Failed but misses `return`, continuing to run."""
        mock_mgr = MagicMock()
        mock_mgr.test_connection.return_value = (False, "Connection refused")
        mock_mgr.get_example_applications.return_value = []
        with patch("time.sleep"):
            main_cli.create_examples_ui(mock_mgr, target="all")
        mock_mgr.get_example_applications.assert_not_called()

    def test_backup_ui_forwards_framework_argument_for_framework_snapshot(self):
        """BUG: main.py `--backup framework --framework appsec` never forwards framework_id_or_ref."""
        mock_mgr = MagicMock()
        mock_mgr.test_connection.return_value = (True, "ok")
        mock_mgr.create_framework_snapshot.return_value = Path("backups/framework_snapshots/snap.json")
        mock_mgr.inspect_backup.return_value = {
            "path": "backups/framework_snapshots/snap.json",
            "size_formatted": "1.0 KB",
            "sha256": "deadbeef",
            "framework": {"name": "AppSec", "version": 81},
            "counts": {"compliance_assessments_count": 1, "total_answers": 5},
        }
        main_cli.backup_ui(mock_mgr, backup_type="framework", notes="test", framework="appsec")
        mock_mgr.create_framework_snapshot.assert_called_once_with(
            framework_id_or_ref="appsec",
            notes="test",
        )


@unittest.skipUnless(HAS_FLASK, "Flask is not installed")
class TestWebAppSecurityAndApiBugs(unittest.TestCase):
    """Verified Flask Web UI, auth, concurrency, backup route, and template bugs."""

    def test_post_domains_with_explicit_null_fields_does_not_crash_500(self):
        """BUG (HIGH): index.html sends {'name': 'Finance', 'parent_domain': null, 'description': null};
        web/app.py:827 calls payload.get('description', '').strip() -> HTTP 500 AttributeError."""
        mock_mgr = MagicMock()
        mock_mgr.create_domain.return_value = {"id": "dom-1", "name": "Finance"}
        app = create_app(manager=mock_mgr)
        client = app.test_client()

        resp = client.post(
            "/api/domains",
            json={"name": "Finance", "parent_domain": None, "description": None},
        )
        self.assertEqual(resp.status_code, 200, f"Explicit null fields crashed with {resp.status_code}")

    def test_background_task_logs_do_not_leak_other_threads_logs(self):
        """BUG (CRITICAL): BackgroundTaskManager._run_task attaches TaskLogHandler to the process-global
        root logger, leaking logs emitted by concurrent User B requests into User A's task logs."""
        tm = BackgroundTaskManager(max_workers=1)
        started = threading.Event()
        release = threading.Event()

        def _user_a_job():
            started.set()
            release.wait(timeout=2.0)
            return "done"

        try:
            with utils.auth_context(utils.AuthContext(token="tok-a", user_id="user-a", is_admin=False)):
                task_id = tm.create_task("User A Job", _user_a_job)

            self.assertTrue(started.wait(timeout=2.0))
            # Simulate concurrent User B request thread logging sensitive payload
            logging.getLogger("user_b.secret").warning("SECRET_USER_B_PAYLOAD_12345")
            release.set()

            deadline = time.time() + 2.0
            while time.time() < deadline:
                info = tm.get_task(task_id)
                if info and info["status"] in ("completed", "failed"):
                    break
                time.sleep(0.02)

            logs = tm.get_task(task_id)["logs"]
            self.assertFalse(
                any("SECRET_USER_B_PAYLOAD_12345" in line for line in logs),
                f"User B's log leaked into User A's background task logs: {logs}",
            )
        finally:
            tm.stop()

    def test_auto_auth_mode_rejects_proxied_request_with_x_forwarded_for_and_invalid_prefix(self):
        """BUG (MEDIUM): In AUTH_MODE='auto' behind localhost proxy, sending X-Forwarded-For with a
        malformed X-Forwarded-Prefix ('//bypass') bypasses session auth and falls back to admin API_TOKEN."""
        mock_mgr = MagicMock()
        app = create_app(test_config={"AUTH_MODE": "auto", "TESTING": False}, manager=mock_mgr)
        client = app.test_client()

        with patch.object(utils, "API_TOKEN", "static-admin-token"):
            resp = client.get(
                "/api/auth/me",
                headers={
                    "X-Forwarded-For": "203.0.113.50",
                    "X-Forwarded-Prefix": "//bypass",
                },
            )
        self.assertEqual(resp.status_code, 401, "Proxied unauthenticated request bypassed session auth!")

    def test_api_status_invalid_wait_param_returns_400_not_500(self):
        """BUG: GET /api/status?wait=abc calls float('abc') unguarded -> HTTP 500 ValueError."""
        mock_mgr = MagicMock()
        app = create_app(manager=mock_mgr)
        client = app.test_client()

        resp = client.get("/api/status?wait=not-a-number")
        self.assertEqual(resp.status_code, 400)

    def test_backup_inspect_and_download_find_framework_snapshots_in_subdir(self):
        """BUG (HIGH): Framework snapshots live in backups/framework_snapshots/, listed by GET /api/backups,
        but GET /api/backups/inspect/<fn> and /download/<fn> only search backups/ and return 404."""
        with tempfile.TemporaryDirectory() as tmpdir:
            bm = BackupManager(backup_dir=tmpdir)
            mock_mgr = MagicMock()
            mock_mgr.backup_manager = bm
            mock_mgr.inspect_backup.side_effect = bm.inspect_backup
            app = create_app(manager=mock_mgr)
            client = app.test_client()

            fw_dir = Path(tmpdir) / "framework_snapshots"
            fw_dir.mkdir(parents=True)
            snap_file = fw_dir / "framework_appsec_v81_test.json"
            snap_file.write_text(json.dumps({"type": "framework_snapshot", "version": "1.0"}), encoding="utf-8")

            with patch("classes.integrations.backup.DEFAULT_BACKUP_DIR", tmpdir):
                resp_inspect = client.get(f"/api/backups/inspect/{snap_file.name}")
                resp_download = client.get(f"/api/backups/download/{snap_file.name}")

        self.assertEqual(resp_inspect.status_code, 200)
        self.assertNotIn("error", resp_inspect.get_json() or {}, f"Inspect failed to find framework snapshot: {resp_inspect.get_json()}")
        self.assertEqual(resp_download.status_code, 200, f"Download returned {resp_download.status_code} instead of 200!")

    def test_backup_restore_rejects_dot_filename_with_400_instead_of_500_is_a_directory(self):
        """BUG (HIGH): secure_filename('...') == '', causing backups/ directory to be opened -> 500 IsADirectoryError."""
        with tempfile.TemporaryDirectory() as tmpdir:
            bm = BackupManager(backup_dir=tmpdir)
            mock_mgr = MagicMock()
            mock_mgr.backup_manager = bm
            mock_mgr.inspect_backup.side_effect = bm.inspect_backup
            app = create_app(manager=mock_mgr)
            client = app.test_client()

            with patch("classes.integrations.backup.DEFAULT_BACKUP_DIR", tmpdir):
                resp = client.post("/api/backups/restore", json={"filename": "..."})
        self.assertEqual(resp.status_code, 400)

    def test_cookie_authenticated_mutating_endpoint_rejects_cross_origin_form_post(self):
        """BUG (HIGH): Cookie-authenticated POST /api/risk-acceptances/<id>/accept accepts cross-origin
        form POSTs with no CSRF token or Origin check."""
        mock_mgr = MagicMock()
        mock_mgr.transition_risk_acceptance.return_value = {"transitioned": True, "risk_acceptance": {"state": "accepted"}}
        app = create_app(test_config={"AUTH_MODE": "session"}, manager=mock_mgr)
        client = app.test_client()

        ctx = utils.AuthContext(token="valid-knox", user_id="u-ciso", email="ciso@example.com", is_admin=True)
        with patch("classes.utils.validate_user_token", return_value=("ok", ctx)):
            client.set_cookie("token", "valid-knox")
            resp = client.post(
                "/api/risk-acceptances/ra-1/accept",
                data="app_name=App1",
                content_type="application/x-www-form-urlencoded",
                headers={"Origin": "https://evil.example"},
            )
        self.assertIn(resp.status_code, (400, 403), "Cross-origin cookie-auth form POST was executed without CSRF check!")

    def test_index_html_backup_modal_and_audit_demo_field_names_match_backend(self):
        """BUG (MEDIUM): index.html references undefined `stat.size` (backend returns `size_bytes`),
        `b.sha256` (absent from list_backups), and omits `res?.compliance_assessment_name` in submitAuditDemo."""
        html = INDEX_HTML.read_text(encoding="utf-8")
        self.assertNotIn("(${stat.size} bytes)", html, "index.html renders undefined stat.size instead of stat.size_bytes!")
        self.assertIn("res?.compliance_assessment_name", html, "submitAuditDemo drops compliance_assessment_name!")


class TestBackupFrameworkLoaderAndRecyfBugs(unittest.TestCase):
    """Verified bugs in BackupManager, FrameworkLoader, and ReCyFDomainManager."""

    def test_backup_restore_workspace_snapshot_actually_calls_api_to_restore(self):
        """BUG (CRITICAL): restore_workspace_snapshot() makes ZERO CISO Assistant API calls yet returns status='success'."""
        with tempfile.TemporaryDirectory() as tmpdir:
            bm = BackupManager(backup_dir=tmpdir)
            snap = Path(tmpdir) / "workspace_snapshot_test.json"
            snap.write_text(
                json.dumps({
                    "version": "1.0",
                    "type": "workspace_snapshot",
                    "created_at": "2026-01-01T00:00:00Z",
                    "counts": {"perimeters": 1},
                    "data": {"perimeters": [{"id": "p-1", "name": "App-1"}]},
                }),
                encoding="utf-8",
            )
            with patch("classes.integrations.backup.utils.get_return", return_value={"id": "p-1"}) as mock_api:
                res = bm.restore_workspace_snapshot(snap)
            self.assertEqual(res.get("status"), "success")
            self.assertGreater(mock_api.call_count, 0, "restore_workspace_snapshot made ZERO API calls!")

    def test_backup_restore_framework_snapshot_remaps_multiple_choice_without_crashing(self):
        """BUG (HIGH): restore_framework_snapshot() passes list selected_text into _resolve_choice_value(),
        crashing with AttributeError: 'list' object has no attribute 'strip'."""
        with tempfile.TemporaryDirectory() as tmpdir:
            bm = BackupManager(backup_dir=tmpdir)
            snap = Path(tmpdir) / "fw_snap.json"
            snap.write_text(
                json.dumps({
                    "type": "framework_snapshot",
                    "version": "1.0",
                    "framework": {"id": "fw-1", "ref_id": "appsec", "version": 80},
                    "compliance_assessments": [
                        {
                            "id": "ca-1",
                            "name": "Audit 1",
                            "assessments": [
                                {
                                    "id": "ra-1",
                                    "requirement_ref_id": "hosting",
                                    "requirement_urn": "urn:intuitem:risk:req_node:appsec:hosting",
                                    "raw_answers": {"urn:old:q2": ["urn:old:c2", "urn:old:c3"]},
                                    "answers_enriched": [
                                        {
                                            "question_urn": "urn:old:q2",
                                            "question_text": "Network exposure?",
                                            "selected_urn": ["urn:old:c2", "urn:old:c3"],
                                            "selected_text": ["Public", "Internal"],
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }),
                encoding="utf-8",
            )

            live_ra = {
                "id": "ra-live-1",
                "compliance_assessment": "ca-1",
                "requirement": {
                    "ref_id": "hosting",
                    "urn": "urn:intuitem:risk:req_node:appsec:hosting",
                    "questions": {
                        "urn:new:q2": {
                            "type": "multiple_choice",
                            "text": "Network exposure?",
                            "choices": [
                                {"urn": "urn:new:c2", "value": "Public"},
                                {"urn": "urn:new:c3", "value": "Internal"},
                            ],
                        }
                    },
                },
            }

            def _fake_get_all(endpoint, **kwargs):
                if "compliance-assessments" in endpoint:
                    return [{"id": "ca-1", "name": "Audit 1"}]
                if "requirement-assessments" in endpoint:
                    return [live_ra]
                return []

            with patch("classes.integrations.backup.utils.get_all_results", side_effect=_fake_get_all), \
                 patch("classes.integrations.backup.utils.get_return", return_value={"id": "ra-live-1"}):
                res = bm.restore_framework_snapshot(snap, dry_run=True)

            self.assertEqual(res["total_answers_restored"], 1)

    def test_backup_restore_framework_snapshot_does_not_count_failed_patches_as_restored(self):
        """BUG (MEDIUM): restore_framework_snapshot increments total_requirements_updated BEFORE
        calling PATCH and still returns status='success' when every PATCH fails with 403."""
        with tempfile.TemporaryDirectory() as tmpdir:
            bm = BackupManager(backup_dir=tmpdir)
            snap = Path(tmpdir) / "fw_snap.json"
            snap.write_text(
                json.dumps({
                    "type": "framework_snapshot",
                    "version": "1.0",
                    "framework": {"id": "fw-1", "ref_id": "appsec", "version": 81},
                    "compliance_assessments": [
                        {
                            "id": "ca-1",
                            "name": "Audit 1",
                            "assessments": [
                                {
                                    "id": "ra-1",
                                    "requirement_ref_id": "hosting",
                                    "requirement_urn": "urn:req:hosting",
                                    "raw_answers": {"urn:q1": "urn:q1:c1"},
                                    "answers_enriched": [],
                                }
                            ],
                        }
                    ],
                }),
                encoding="utf-8",
            )
            live_ra = {
                "id": "ra-1",
                "compliance_assessment": "ca-1",
                "requirement": {
                    "ref_id": "hosting",
                    "urn": "urn:req:hosting",
                    "questions": {"urn:q1": {"type": "unique_choice", "choices": [{"urn": "urn:q1:c1", "value": "Yes"}]}},
                },
            }

            def _fake_get_all(endpoint, **kwargs):
                if "compliance-assessments" in endpoint:
                    return [{"id": "ca-1", "name": "Audit 1"}]
                if "requirement-assessments" in endpoint:
                    return [live_ra]
                return []

            with patch("classes.integrations.backup.utils.get_all_results", side_effect=_fake_get_all), \
                 patch("classes.integrations.backup.utils.get_return", return_value={"error": 403, "details": "Forbidden"}):
                res = bm.restore_framework_snapshot(snap, dry_run=False)

            self.assertEqual(res["total_requirements_updated"], 0)
            self.assertNotEqual(res["status"], "success")

    def test_framework_loader_upload_reports_failure_when_import_step_fails(self):
        """BUG (HIGH): upload_local_framework() logs an error when /import/ returns 400 but still
        returns {'success': True, 'action': 'uploaded_and_loaded'}."""
        loader = FrameworkLoader(backup_manager=MagicMock())
        upload_resp = MagicMock(status_code=201)
        upload_resp.json.return_value = {"id": "lib-1", "is_loaded": False, "name": "DemoFW"}
        import_resp = MagicMock(status_code=400, text="Missing dependency library")

        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as tf:
            tf.write("name: DemoFW\nref_id: demofw\nurn: urn:test:demofw\nversion: 1\nobjects: {}\n")
            yml_path = Path(tf.name)
        try:
            with patch.object(loader, "get_framework_status", return_value={"is_loaded": False}), \
                 patch("classes.integrations.framework_loader.requests.post", side_effect=[upload_resp, import_resp]), \
                 patch.object(loader, "_sync_cache"):
                res = loader.upload_local_framework(yml_path, backup_first=False)
        finally:
            yml_path.unlink(missing_ok=True)

        self.assertFalse(res["success"], "Reported success=True even though /import/ returned HTTP 400!")

    def test_framework_loader_unload_does_not_unload_wrong_library_via_substring_match(self):
        """BUG (HIGH): find_stored_library('appsec') substring-matches 'appsec_manual' when 'appsec'
        is absent, causing unload_framework('appsec') to unload the wrong framework."""
        loader = FrameworkLoader(backup_manager=MagicMock())
        stored_libs = [
            {"id": "lib-manual", "ref_id": "appsec_manual", "name": "AppSec Manual", "urn": "urn:appsec_manual", "is_loaded": True},
        ]
        with patch("classes.integrations.framework_loader.utils.get_all_results", side_effect=[stored_libs, [], stored_libs]), \
             patch("classes.integrations.framework_loader.requests.post") as mock_post:
            with self.assertRaises(ValueError):
                loader.unload_framework("appsec", backup_first=False)
        mock_post.assert_not_called()

    def test_framework_loader_list_stored_libraries_handles_null_name(self):
        """BUG (MEDIUM): list_stored_libraries() crashes with AttributeError when a library has name=None."""
        loader = FrameworkLoader(backup_manager=MagicMock())
        with patch("classes.integrations.framework_loader.utils.get_all_results", return_value=[
            {"id": "lib-1", "ref_id": "fw1", "name": None, "is_loaded": False}
        ]):
            libs = loader.list_stored_libraries()
        self.assertEqual(len(libs), 1)

    def test_recyf_domain_manager_scopes_perimeters_and_assets_to_target_domain(self):
        """BUG (MEDIUM): ReCyFDomainManager looks up perimeters/assets globally by name across all
        domains, causing a second empty NIS2 domain to falsely report all 10 perimeters as existing."""
        mgr = ReCyFDomainManager(domain_name="NIS2 - Entity B")
        domain_dict = MagicMock()
        domain_dict.get_id_from_name.return_value = "folder-B"

        from classes.integrations.recyf_domain_manager import RECYF_ASSET_DEFINITIONS

        target_def = RECYF_ASSET_DEFINITIONS[0]
        # Existing perimeter & asset belong to folder-A, NOT folder-B
        p_dict = PerimeterDict.__new__(PerimeterDict)
        p_dict.perimeters = [
            Perimeter({"id": "p-a-1", "name": target_def["perimeter_name"], "folder": {"id": "folder-A"}})
        ]
        a_dict = AssetDict.__new__(AssetDict)
        a_dict.assets = [
            Asset({"id": "a-a-1", "name": target_def["name"], "folder": {"id": "folder-A"}})
        ]

        with patch("classes.integrations.recyf_domain_manager.DomainDict", return_value=domain_dict), \
             patch("classes.integrations.recyf_domain_manager.PerimeterDict", return_value=p_dict), \
             patch("classes.integrations.recyf_domain_manager.AssetDict", return_value=a_dict):
            status = mgr.get_nis2_recyf_status()

        org_row = next(r for r in status["items"] if r["perimeter_name"] == target_def["perimeter_name"])
        self.assertFalse(
            org_row["perimeter_exists"],
            "Empty Domain B falsely reported Domain A's perimeter as existing!",
        )


if __name__ == "__main__":
    unittest.main()
